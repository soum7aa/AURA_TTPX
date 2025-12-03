# app.py
from flask import Flask, Response, request, jsonify, stream_with_context, send_from_directory
import queue, threading, json, time, os, hashlib, zipfile, re, math
from pathlib import Path
from monitor.process_monitor import ProcessMonitor
from monitor.network_monitor import NetworkMonitor
from monitor.file_monitor import FileMonitor, default_watch_paths
from mitigation.actions import MitigationEngine
from detection.anomaly_model import SimpleAnomalyModel
from detection.signature import YaraScanner
import numpy as np
try:
    import requests
except ImportError:
    requests = None

# simple in-memory incident store
INCIDENTS = []
MAX_INCIDENTS = 500

# Download blocking configuration
DOWNLOAD_BLOCKING_ENABLED = True  # Enable/disable automatic download blocking
BLOCKED_DOWNLOADS = []  # Track blocked downloads for alerts
MAX_BLOCKED_DOWNLOADS = 100

# background scan state
SCAN_STATE = {
    'running': False,
    'started_at': None,
    'paths': [],
    'settings': {'max_files': 5000, 'max_size_bytes': 50*1024*1024, 'include_exts': None},
    'total_listed': 0,
    'scanned': 0,
    'hits_count': 0,
    'hits_sample': [],
    'message': ''
}
_SCAN_CANCEL = threading.Event()

app = Flask(__name__, static_folder='static')

# central event queue
event_q = queue.Queue()

# Config persistence
CONFIG_PATH = Path(__file__).parent / 'config.json'
UPLOAD_DIR = Path(__file__).parent / 'uploads'

EICAR_SIGNATURE = b"X5O!P%@AP[4PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
BASE64_HEUR_RE = re.compile(rb'(?:[A-Za-z0-9+/]{80,})(?:={0,2})')
URL_HEUR_RE = re.compile(rb'https?://[^\s]{12,}', re.IGNORECASE)
SUSPICIOUS_BYTE_TERMS = [
    b'powershell', b'-enc', b'-encodedcommand', b'invoke-mimikatz', b'invoke-expression',
    b'certutil', b'bitsadmin', b'wscript.shell', b'createobject("wscript.shell"',
    b'rundll32', b'regsvr32', b'mshta', b'cmd.exe /c', b'cmd /c', b'net user', b'net localgroup',
    b'add-mppreference', b'schtasks', b'ftp -s', b'payload', b'mimikatz', b'spwnshell',
    b'virtualalloc', b'writeprocessmemory', b'createprocess', b'createremotethread',
    b'::set shell=', b'exec(', b'eval(', b'base64.b64decode(', b'import socket', b'socket.socket',
    b'webclient.downloadstring', b'webclient.downloadfile'
]
SUSPICIOUS_TEXT_TERMS = [
    'invoke-mimikatz', 'powershell -enc', 'powershell.exe -enc',
    'new-object net.webclient', 'downloadstring', 'downloadfile', 'invoke-expression',
    'from ctypes import', 'subprocess.Popen', 'subprocess.call', 'os.system',
    'base64.b64decode(', 'requests.post(', 'requests.get(', 'add_mppreference',
    'document_open', 'autoopen', 'workbook_open', 'shell('
]
SUSPICIOUS_ARCHIVE_EXTS = (
    '.ps1', '.vbs', '.vbe', '.js', '.jse', '.bat', '.cmd', '.hta', '.lnk',
    '.wsf', '.exe', '.dll', '.scr', '.msi', '.jar', '.reg'
)
MACRO_INDICATOR_FILENAMES = (
    'vbaproject.bin', 'word/vba', 'xl/vba', 'ppt/vba', 'macros/', 'macro/',
    'word/_rels', 'xl/_rels', 'ppt/_rels'
)


def ensure_upload_dir():
    try:
        UPLOAD_DIR.mkdir(exist_ok=True)
    except Exception:
        pass


def analyze_buffer(buf, context_label):
    """Return heuristic findings for a raw bytes buffer."""
    findings = set()
    if not buf or len(buf) == 0:
        return findings

    upper = buf.upper()
    if EICAR_SIGNATURE in upper:
        findings.add(f'{context_label}: EICAR signature detected')

    lower = buf.lower()
    
    # Check for suspicious byte patterns
    for term in SUSPICIOUS_BYTE_TERMS:
        if term in lower:
            try:
                term_str = term.decode('utf-8', errors='ignore')
            except Exception:
                term_str = str(term)
            findings.add(f'{context_label}: contains "{term_str}"')

    # Base64 detection - look for large base64 strings (potential encoded payloads)
    base64_matches = BASE64_HEUR_RE.findall(buf)
    if base64_matches:
        # Count total base64 length
        total_b64 = sum(len(m) for m in base64_matches)
        if total_b64 > 200:  # Significant base64 content
            findings.add(f'{context_label}: large Base64 payload detected ({len(base64_matches)} matches)')

    # URL detection with execution context
    url_matches = URL_HEUR_RE.findall(buf)
    if url_matches:
        execution_indicators = [b'powershell', b'cmd.exe', b'curl', b'wget', b'bitsadmin', b'requests', b'iex', b'invoke-webrequest']
        if any(ind in lower for ind in execution_indicators):
            findings.add(f'{context_label}: embedded URL with execution tooling ({len(url_matches)} URLs found)')
        elif len(url_matches) > 5:  # Many URLs might indicate C2 communication
            findings.add(f'{context_label}: multiple embedded URLs detected ({len(url_matches)} URLs)')

    # Try to decode as text for text-based pattern matching
    text = ''
    try:
        text = buf.decode('utf-8', errors='ignore').lower()
    except Exception:
        try:
            text = buf.decode('latin-1', errors='ignore').lower()
        except Exception:
            pass

    if text:
        # Check for suspicious text patterns
        for phrase in SUSPICIOUS_TEXT_TERMS:
            if phrase.lower() in text:
                findings.add(f'{context_label}: contains "{phrase}"')
        
        # Additional pattern checks
        if 'shellcode' in text or 'payload' in text:
            findings.add(f'{context_label}: contains shellcode/payload references')
        
        # Check for obfuscation patterns
        if text.count('\\x') > 10 or text.count('\\u') > 10:
            findings.add(f'{context_label}: potential obfuscated code detected')
        
        # Check for suspicious function calls
        suspicious_funcs = ['eval(', 'exec(', 'compile(', '__import__', 'getattr(', 'setattr(']
        for func in suspicious_funcs:
            if func in text:
                findings.add(f'{context_label}: contains dangerous function call "{func}"')

    # Check for high entropy (potential encryption/compression)
    if len(buf) > 100:
        try:
            byte_freq = {}
            for byte in buf:
                byte_freq[byte] = byte_freq.get(byte, 0) + 1
            entropy = -sum((freq / len(buf)) * math.log2(freq / len(buf)) for freq in byte_freq.values() if freq > 0)
            if entropy > 7.5:  # High entropy suggests encryption/compression
                findings.add(f'{context_label}: high entropy detected (potential encryption/compression)')
        except Exception:
            pass

    return findings

def _load_watch_paths():
    try:
        if CONFIG_PATH.exists():
            with open(CONFIG_PATH, 'r', encoding='utf-8') as fh:
                cfg = json.load(fh)
                paths = cfg.get('watch_paths') or []
                # filter to existing directories only at load
                return [p for p in paths if os.path.isdir(p)]
    except Exception:
        pass
    return default_watch_paths()

def _save_watch_paths(paths):
    try:
        # merge with existing
        cfg = {}
        if CONFIG_PATH.exists():
            try:
                with open(CONFIG_PATH, 'r', encoding='utf-8') as fh:
                    cfg = json.load(fh) or {}
            except Exception:
                cfg = {}
        cfg['watch_paths'] = paths
        with open(CONFIG_PATH, 'w', encoding='utf-8') as fh:
            json.dump(cfg, fh, indent=2)
        return True
    except Exception:
        return False

def _check_path_access(p):
    ok = False
    err = None
    try:
        if not os.path.isdir(p):
            err = 'not_a_directory'
        else:
            # attempt to list to verify permission
            try:
                os.listdir(p)
                ok = True
            except PermissionError:
                err = 'permission_denied'
            except Exception as e:
                err = str(e)
    except Exception as e:
        err = str(e)
    return ok, err

# Start monitors
proc_monitor = ProcessMonitor(event_q, interval=0.2)  # Faster process monitoring
net_monitor = NetworkMonitor(event_q, interval=0.5)   # Faster network monitoring
file_mon = FileMonitor(event_q, paths=_load_watch_paths())
proc_monitor.start()
net_monitor.start()
file_mon.start()

# detectors & mitigator
mitigator = MitigationEngine()
detector = SimpleAnomalyModel()
scanner = YaraScanner()  # will load yara rules if present

# optional: train detector on short baseline (very small fallback)
try:
    bs = []
    for _ in range(10):
        ev = event_q.get(timeout=1)
        if ev.get('type')=='process_sample':
            bs.append([ev.get('cpu_percent') or 0.0, ev.get('mem_percent') or 0.0])
    if len(bs) >= 5:
        X = np.array(bs)
        detector.train(X)
except Exception:
    pass


@app.route('/')
def index():
    return send_from_directory('static', 'index.html')


@app.route('/scan-file')
def scan_file_page():
    return send_from_directory('static', 'scan-file.html')


@app.route('/test-malicious')
def test_malicious():
    return send_from_directory('static', 'test-malicious.html')


@app.route('/ttpxhunter')
def ttpxhunter_page():
    return send_from_directory('static', 'ttpxhunter.html')


@app.route('/api/stream')
def stream():
    print('[Stream] New client connected to /api/stream')
    def gen():
        # Send initial connection message
        yield f': stream started\n\n'
        event_count = 0
        last_log_time = time.time()
        while True:
            try:
                event = event_q.get(timeout=5)
                event_count += 1
                event_type = event.get("type", "unknown")
                
                # Log first 50 events for debugging, then every 100
                if event_count <= 50:
                    print(f'[Stream] Event #{event_count}: type={event_type}, queue_size={event_q.qsize()}')
                elif event_count % 100 == 0:
                    print(f'[Stream] Sent {event_count} events (last: {event_type}, queue_size={event_q.qsize()})')
                    
            except queue.Empty:
                # Log periodically that we're waiting
                current_time = time.time()
                if current_time - last_log_time > 30:  # Every 30 seconds
                    print(f'[Stream] Waiting for events... (queue empty, {event_count} events sent so far)')
                    last_log_time = current_time
                yield ':\n\n'  # keepalive comment for SSE
                continue

            out = { 'event': event }

            # if process sample, run detectors
            if event.get('type')=='process_sample':
                features = np.array([event['cpu_percent'] or 0.0, event['mem_percent'] or 0.0])
                label = detector.predict(features)
                score = detector.score(features)
                out['detection'] = { 'label': int(label), 'score': float(score) }

            # run yara on executable path if exists
            exe = event.get('exe')
            if exe:
                yara_res = scanner.scan_file(exe)
                if yara_res:
                    out['yara'] = yara_res

            # File events → YARA scan + Download blocking
            if event.get('type')=='file_event':
                file_path = event.get('path')
                is_download = event.get('is_download', False)
                
                # Scan ALL file events for threats (not just downloads)
                y = None
                heuristics = []
                file_size = 0
                
                try:
                    if os.path.exists(file_path):
                        file_size = os.path.getsize(file_path)
                        # Only scan if file has some content
                        if file_size > 0:
                            # Always run YARA scan on file events
                            y = scanner.scan_file(file_path)
                            
                            # Run heuristic analysis on file content
                            # For downloads: check first 1MB
                            # For other files: check first 512KB (faster)
                            scan_size = min(1024*1024, file_size) if is_download else min(512*1024, file_size)
                            if scan_size > 0 and file_size < 50*1024*1024:  # Skip files > 50MB
                                try:
                                    with open(file_path, 'rb') as fh:
                                        chunk = fh.read(scan_size)
                                        context = 'download' if is_download else 'file'
                                        heur_findings = analyze_buffer(chunk, context)
                                        if heur_findings:
                                            heuristics = sorted(list(heur_findings))
                                except Exception as e:
                                    print(f'[File Scan] Error reading {file_path}: {e}')
                except Exception as e:
                    print(f'[File Scan] Error scanning {file_path}: {e}')
                
                if y:
                    out['yara'] = y
                    out['mitre'] = out.get('mitre') or []
                if heuristics:
                    out['heuristics'] = heuristics
                
                suspicious = bool(out.get('yara')) or bool(out.get('heuristics'))
                
                # Log suspicious files for debugging
                if suspicious:
                    print(f'[File Scan] ⚠️ Suspicious file detected: {os.path.basename(file_path)}')
                    if y:
                        print(f'  YARA matches: {y}')
                    if heuristics:
                        print(f'  Heuristics: {heuristics[:3]}...')  # Show first 3
                
                # For downloads, check if we should block immediately
                if is_download and suspicious and DOWNLOAD_BLOCKING_ENABLED:
                    # Filter out generic PE matches for download blocking (reduce false positives)
                    suspicious_rules = [r for r in (y or []) if 'generic_pe' not in str(r).lower()]
                    has_real_threat = bool(suspicious_rules) or bool(heuristics)
                    
                    if has_real_threat:
                        # Block the download
                        print(f'[Download Block] 🛡️ Blocking malicious download: {os.path.basename(file_path)}')
                        print(f'  Reason: YARA={bool(suspicious_rules)}, Heuristics={bool(heuristics)}')
                        block_result = mitigator.block_download(file_path)
                        out['download_blocked'] = True
                        out['block_result'] = block_result
                        if block_result.get('status') == 'ok':
                            print(f'[Download Block] ✅ File blocked and deleted: {os.path.basename(file_path)}')
                            if block_result.get('quarantined'):
                                print(f'  Quarantined to: {block_result.get("quarantined")}')
                        else:
                            print(f'[Download Block] ⚠️ Blocking failed: {block_result.get("error", "unknown error")}')
                        
                        # Store blocked download alert
                        blocked_info = {
                            'ts': time.time(),
                            'file': os.path.basename(file_path),
                            'path': file_path,
                            'size': file_size,
                            'yara': y or [],
                            'heuristics': heuristics,
                            'download_name': event.get('download_name'),
                            'block_result': block_result
                        }
                        BLOCKED_DOWNLOADS.insert(0, blocked_info)
                        if len(BLOCKED_DOWNLOADS) > MAX_BLOCKED_DOWNLOADS:
                            BLOCKED_DOWNLOADS.pop()
                
                if suspicious:
                    incident = {
                        'ts': time.time(),
                        'event': event,
                        'detection': out.get('detection'),
                        'yara': out.get('yara'),
                        'heuristics': out.get('heuristics'),
                        'mitre': out.get('mitre'),
                        'download_blocked': out.get('download_blocked', False)
                    }
                    INCIDENTS.append(incident)
                    if len(INCIDENTS) > MAX_INCIDENTS:
                        del INCIDENTS[:len(INCIDENTS)-MAX_INCIDENTS]

            # Process anomalies → store incident
            if event.get('type')=='process_sample' and out.get('detection') and out['detection'].get('label') == -1:
                incident = {
                    'ts': time.time(),
                    'event': event,
                    'detection': out.get('detection'),
                    'yara': out.get('yara'),
                    'mitre': out.get('mitre')
                }
                INCIDENTS.append(incident)
                if len(INCIDENTS) > MAX_INCIDENTS:
                    del INCIDENTS[:len(INCIDENTS)-MAX_INCIDENTS]

            yield f"data: {json.dumps(out, default=str)}\n\n"

    return Response(stream_with_context(gen()), mimetype='text/event-stream')


@app.route('/api/mitigate', methods=['POST'])
def api_mitigate():
    data = request.json or {}
    action = data.get('action')
    if action == 'kill_process':
        pid = data.get('pid')
        res = mitigator.kill_process(pid)
        return jsonify(res)
    if action == 'quarantine_file':
        path = data.get('path')
        res = mitigator.quarantine_file(path)
        return jsonify(res)
    if action == 'block_download':
        path = data.get('path')
        res = mitigator.block_download(path)
        return jsonify(res)
    return jsonify({'status':'error','error':'unknown action'}), 400


@app.route('/api/yara/reload', methods=['POST'])
def api_yara_reload():
    ok = scanner.reload()
    return jsonify({'status': 'ok' if ok else 'no_rules'})


@app.route('/api/incidents', methods=['GET'])
def api_incidents():
    # return newest first
    return jsonify(list(reversed(INCIDENTS)))


@app.route('/api/yara/status', methods=['GET'])
def api_yara_status():
    has_engine = scanner.rules is not None
    fallback_cnt = len(getattr(scanner, 'fallback_strings', []) or [])
    return jsonify({
        'engine': 'yara' if has_engine else 'fallback' if fallback_cnt else 'none',
        'fallback_strings': fallback_cnt
    })


@app.route('/api/status', methods=['GET'])
def api_status():
    """Check status of monitors and event queue"""
    global proc_monitor, net_monitor, file_mon
    
    status = {
        'monitors': {
            'process': proc_monitor.is_alive() if proc_monitor else False,
            'network': net_monitor.is_alive() if net_monitor else False,
            'file': file_mon.is_alive() if file_mon else False
        },
        'event_queue': {
            'size': event_q.qsize(),
            'maxsize': event_q.maxsize if hasattr(event_q, 'maxsize') else 'unlimited'
        },
        'download_blocking': {
            'enabled': DOWNLOAD_BLOCKING_ENABLED,
            'blocked_count': len(BLOCKED_DOWNLOADS)
        },
        'incidents': len(INCIDENTS)
    }
    
    # Add monitor details if available
    if file_mon:
        try:
            status['file_monitor_paths'] = file_mon.get_paths()
        except:
            status['file_monitor_paths'] = []
    
    return jsonify(status)


@app.route('/api/paths', methods=['GET', 'POST'])
def api_paths():
    if request.method == 'GET':
        paths = file_mon.get_paths()
        statuses = []
        for p in paths:
            ok, err = _check_path_access(p)
            statuses.append({'path': p, 'accessible': bool(ok), 'error': err})
        return jsonify({'paths': paths, 'statuses': statuses})
    data = request.json or {}
    paths = data.get('paths') or []
    ok = file_mon.reconfigure_paths(paths)
    saved = False
    if ok:
        saved = _save_watch_paths(file_mon.get_paths())
    out_paths = file_mon.get_paths()
    statuses = []
    for p in out_paths:
        a, e = _check_path_access(p)
        statuses.append({'path': p, 'accessible': bool(a), 'error': e})
    return jsonify({'status': 'ok' if ok else 'error', 'saved': bool(saved), 'paths': out_paths, 'statuses': statuses})


@app.route('/api/scan_paths', methods=['POST'])
def api_scan_paths():
    """Recursively scan watched paths. Returns summary counts and sample hits.
    Intended as an on-demand operation; may take time on large trees.
    """
    paths = file_mon.get_paths()
    max_files = int((request.json or {}).get('max_files') or 5000)
    max_size_bytes = int((request.json or {}).get('max_size_bytes') or (50 * 1024 * 1024))
    include_exts = (request.json or {}).get('include_exts') or None  # e.g., ['.exe','.dll','.ps1']
    hits = []
    total = 0
    scanned = 0
    for root in paths:
        try:
            for dirpath, dirnames, filenames in os.walk(root):
                # prevent deep trees from blocking forever
                for fn in filenames:
                    total += 1
                    if scanned >= max_files:
                        break
                    fp = os.path.join(dirpath, fn)
                    try:
                        if include_exts:
                            _, ext = os.path.splitext(fn)
                            if ext.lower() not in [e.lower() for e in include_exts]:
                                continue
                        st = os.stat(fp)
                        if st.st_size > max_size_bytes:
                            continue
                        scanned += 1
                        y = scanner.scan_file(fp)
                        if y:
                            hits.append({'path': fp, 'yara': y[:10]})
                            # also record incident (file evidence)
                            INCIDENTS.append({'ts': time.time(), 'event': {'type':'file_event','subtype':'scan','path': fp, 'timestamp': time.time()}, 'yara': y})
                            if len(INCIDENTS) > MAX_INCIDENTS:
                                del INCIDENTS[:len(INCIDENTS)-MAX_INCIDENTS]
                    except Exception:
                        continue
                if scanned >= max_files:
                    break
        except Exception:
            continue
        if scanned >= max_files:
            break
    return jsonify({'status':'ok','paths': paths,'total_listed': total,'scanned': scanned,'hits_count': len(hits),'hits': hits[:50]})


def _background_scan(paths, settings):
    SCAN_STATE.update({
        'running': True,
        'started_at': time.time(),
        'paths': list(paths),
        'settings': settings,
        'total_listed': 0,
        'scanned': 0,
        'hits_count': 0,
        'hits_sample': [],
        'message': ''
    })
    _SCAN_CANCEL.clear()
    max_files = int(settings.get('max_files') or 5000)
    max_size_bytes = int(settings.get('max_size_bytes') or (50*1024*1024))
    include_exts = settings.get('include_exts')
    if include_exts:
        include_exts = [e.lower() for e in include_exts]
    try:
        for root in paths:
            if _SCAN_CANCEL.is_set():
                break
            for dirpath, dirnames, filenames in os.walk(root):
                if _SCAN_CANCEL.is_set():
                    break
                for fn in filenames:
                    if _SCAN_CANCEL.is_set():
                        break
                    SCAN_STATE['total_listed'] += 1
                    if SCAN_STATE['scanned'] >= max_files:
                        break
                    fp = os.path.join(dirpath, fn)
                    try:
                        if include_exts:
                            _, ext = os.path.splitext(fn)
                            if ext.lower() not in include_exts:
                                continue
                        st = os.stat(fp)
                        if st.st_size > max_size_bytes:
                            continue
                        SCAN_STATE['scanned'] += 1
                        y = scanner.scan_file(fp)
                        if y:
                            SCAN_STATE['hits_count'] += 1
                            sample_item = {'path': fp, 'yara': y[:10]}
                            if len(SCAN_STATE['hits_sample']) < 50:
                                SCAN_STATE['hits_sample'].append(sample_item)
                            INCIDENTS.append({'ts': time.time(), 'event': {'type':'file_event','subtype':'scan','path': fp, 'timestamp': time.time()}, 'yara': y})
                            if len(INCIDENTS) > MAX_INCIDENTS:
                                del INCIDENTS[:len(INCIDENTS)-MAX_INCIDENTS]
                    except Exception:
                        continue
                if SCAN_STATE['scanned'] >= max_files:
                    break
    finally:
        SCAN_STATE['running'] = False


@app.route('/api/scan_paths/start', methods=['POST'])
def api_scan_paths_start():
    if SCAN_STATE.get('running'):
        return jsonify({'status':'busy', 'state': SCAN_STATE})
    paths = file_mon.get_paths()
    body = request.json or {}
    settings = {
        'max_files': int(body.get('max_files') or 5000),
        'max_size_bytes': int(body.get('max_size_bytes') or (50*1024*1024)),
        'include_exts': body.get('include_exts') or None
    }
    t = threading.Thread(target=_background_scan, args=(paths, settings), daemon=True)
    t.start()
    return jsonify({'status':'started', 'state': SCAN_STATE})


@app.route('/api/scan_paths/status', methods=['GET'])
def api_scan_paths_status():
    return jsonify(SCAN_STATE)


@app.route('/api/scan_paths/cancel', methods=['POST'])
def api_scan_paths_cancel():
    if SCAN_STATE.get('running'):
        _SCAN_CANCEL.set()
        return jsonify({'status':'cancelling'})
    return jsonify({'status':'idle'})


@app.route('/api/scan_settings', methods=['GET', 'POST'])
def api_scan_settings():
    # store/retrieve scan settings in config.json
    cfg = {}
    if CONFIG_PATH.exists():
        try:
            with open(CONFIG_PATH, 'r', encoding='utf-8') as fh:
                cfg = json.load(fh) or {}
        except Exception:
            cfg = {}
    if request.method == 'GET':
        return jsonify(cfg.get('scan_settings') or {'max_files': 5000, 'max_size_bytes': 50*1024*1024, 'include_exts': None})
    body = request.json or {}
    cfg['scan_settings'] = {
        'max_files': int(body.get('max_files') or 5000),
        'max_size_bytes': int(body.get('max_size_bytes') or (50*1024*1024)),
        'include_exts': body.get('include_exts') or None
    }
    try:
        with open(CONFIG_PATH, 'w', encoding='utf-8') as fh:
            json.dump(cfg, fh, indent=2)
        return jsonify({'status':'ok'})
    except Exception as e:
        return jsonify({'status':'error','error': str(e)}), 500


@app.route('/api/upload_scan', methods=['POST'])
def api_upload_scan():
    ensure_upload_dir()
    f = request.files.get('file')
    if not f or not f.filename:
        return jsonify({'status':'error','error':'no_file'}), 400
    name = f.filename
    safe_name = name.replace('..','_').replace('/','_').replace('\\','_')
    dest = UPLOAD_DIR / safe_name
    try:
        f.save(str(dest))
    except Exception as e:
        return jsonify({'status':'error','error': str(e)}), 500

    try:
        file_size = os.path.getsize(dest)
    except Exception:
        file_size = 0

    sha256_hash = None
    try:
        h = hashlib.sha256()
        with open(dest, 'rb') as fh:
            for chunk in iter(lambda: fh.read(65536), b''):
                if not chunk:
                    break
                h.update(chunk)
        sha256_hash = h.hexdigest()
    except Exception:
        sha256_hash = None

    # simple type sniff (magic + extension hint)
    ftype = 'unknown'
    ext_hint = os.path.splitext(name)[1].lower()
    try:
        with open(dest, 'rb') as fh:
            head = fh.read(8)
        if head.startswith(b'MZ'):
            ftype = 'pe'
        elif head.startswith(b'%PDF'):
            ftype = 'pdf'
        elif head.startswith(b'PK'):
            # Office Open XML are ZIP containers (pptx, docx, xlsx)
            if ext_hint in ('.pptx', '.docx', '.xlsx'):
                ftype = 'office_zip'
            else:
                ftype = 'zip'
        else:
            # rough extension hint
            ext = ext_hint
            if ext in ('.doc','.docx','.xls','.xlsx','.ppt','.pptx'):
                ftype = 'office'
    except Exception:
        pass

    # Initialize analysis tracking variables
    heuristics_set = set()
    analysis_notes = []
    
    # Run YARA scan
    yara_hits = []
    try:
        scan_result = scanner.scan_file(str(dest))
        if scan_result:
            yara_hits = scan_result if isinstance(scan_result, list) else [scan_result]
    except Exception as exc:
        analysis_notes.append(f'YARA scan error: {exc}')
    
    # Filter PE-only signatures if file is clearly not PE
    if ftype != 'pe' and yara_hits:
        yara_hits = [r for r in yara_hits if str(r).lower() not in ('generic_pe_executable','generic_pe','pe_executable')]

    # Primary buffer inspection (first 2 MB for better coverage)
    primary_chunk = b''
    try:
        with open(dest, 'rb') as fh:
            read_size = min(2 * 1024 * 1024, file_size) if file_size > 0 else (2 * 1024 * 1024)
            primary_chunk = fh.read(read_size)
        if primary_chunk:
            heuristics_set.update(analyze_buffer(primary_chunk, 'file'))
    except Exception as exc:
        analysis_notes.append(f'Failed to read file content: {exc}')
    
    # Additional scan: read from middle and end of file for better detection
    if file_size > 1024 * 1024:
        try:
            with open(dest, 'rb') as fh:
                # Read middle chunk
                mid_pos = file_size // 2
                fh.seek(max(0, mid_pos - 51200), 0)
                mid_chunk = fh.read(102400)
                if mid_chunk:
                    heuristics_set.update(analyze_buffer(mid_chunk, 'file:mid'))
                
                # Read end chunk
                fh.seek(max(0, file_size - 102400), 0)
                end_chunk = fh.read(102400)
                if end_chunk:
                    heuristics_set.update(analyze_buffer(end_chunk, 'file:end'))
        except Exception:
            pass

    # Inspect archives (ZIP and Office Open XML)
    if zipfile.is_zipfile(dest):
        if ftype == 'unknown':
            ftype = 'zip'
        try:
            with zipfile.ZipFile(dest) as zf:
                for idx, info in enumerate(zf.infolist()):
                    if idx >= 25:
                        analysis_notes.append('Archive inspection truncated after 25 entries')
                        break
                    lower_name = info.filename.lower()
                    for indicator in MACRO_INDICATOR_FILENAMES:
                        if indicator in lower_name:
                            heuristics_set.add(f'archive entry "{info.filename}" indicates potential Office macro payload')
                    if lower_name.endswith(SUSPICIOUS_ARCHIVE_EXTS):
                        heuristics_set.add(f'archive contains potentially dangerous file type: {info.filename}')
                    if info.file_size <= 256000:
                        try:
                            entry_data = zf.read(info.filename)
                            heuristics_set.update(analyze_buffer(entry_data, f'archive:{info.filename}'))
                        except Exception:
                            continue
        except Exception as exc:
            analysis_notes.append(f'Archive inspection failed: {exc}')

    # Explicit EICAR fallback detection if YARA was not already triggered
    if primary_chunk and not any('EICAR' in str(hit) for hit in yara_hits):
        if EICAR_SIGNATURE in primary_chunk.upper():
            heuristics_set.add('file: EICAR signature detected (fallback)')

    # record as incident if anything suspicious
    heur_list = sorted(heuristics_set)
    if yara_hits or heur_list:
        INCIDENTS.append({
            'ts': time.time(),
            'event': {'type':'file_event','subtype':'upload_scan','path': str(dest), 'timestamp': time.time()},
            'yara': yara_hits,
            'heuristics': heur_list
        })
        if len(INCIDENTS) > MAX_INCIDENTS:
            del INCIDENTS[:len(INCIDENTS)-MAX_INCIDENTS]

    return jsonify({
        'status': 'ok',
        'file': {'name': name, 'size': file_size, 'type': ftype, 'sha256': sha256_hash},
        'yara': yara_hits,
        'heuristics': heur_list,
        'analysis': analysis_notes
    })

@app.route('/api/test_url', methods=['POST'])
def api_test_url():
    """Enhanced URL safety testing endpoint with advanced phishing + defacement + malware hosting heuristics.

    Note: This uses lightweight heuristics and optional live page fetch. It is educational and not a replacement for
    enterprise threat intel feeds.
    """
    import re
    import urllib.parse
    from urllib.parse import urlparse
    from difflib import SequenceMatcher
    
    data = request.json or {}
    url = data.get('url', '').strip()
    fetch = bool(data.get('fetch', True))
    
    if not url:
        return jsonify({'status': 'error', 'error': 'No URL provided'}), 400
    
    # Add protocol if missing
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path = (parsed.path or '/')
        query = (parsed.query or '')
        
        # Initialize result
        result = {
            'url': url,
            'domain': domain,
            'path': path,
            'query': query,
            'safety_rating': 'safe',
            'is_safe': True,
            'primary_category': 'benign',  # phishing | defacement | malware | scam | benign | unknown
            'categories': [],
            'threats': [],
            'warnings': [],
            'details': []
        }
        
        # Known malicious domains (expanded list)
        malicious_domains = {
            'malware.com', 'virus.net', 'trojan.org', 'phishing.site',
            'suspicious-domain.com', 'malicious-ip.net', 'botnet.cc',
            'c2-server.com', 'malware-distribution.net', 'fake-bank.com',
            'phishing-paypal.com', 'malicious-download.net',
            'test-malware.com', 'demo-phishing.net', 'fake-virus.org',
            'malicious-test.com', 'suspicious-demo.net',
            'phishing-bank.com', 'fake-paypal.com', 'malicious-command-center.com',
            'suspicious-proxy.net', 'malware-distribution.net',
            # Real-world phishing domains (educational examples)
            'br-icloud.com.br', 'apple-security.com', 'microsoft-update.net',
            'paypal-security.org', 'amazon-support.net', 'google-security.com',
            'facebook-login.net', 'twitter-verify.org', 'instagram-help.com'
        }
        
        # Check against known malicious domains
        if domain in malicious_domains:
            result['safety_rating'] = 'danger'
            result['is_safe'] = False
            result['threats'].append('Known malicious/phishing domain')
            result['details'].append(f'Domain "{domain}" is flagged as malicious/phishing')
        
        # Brand impersonation detection
        legitimate_brands = {
            'apple': ['icloud', 'apple', 'itunes', 'appstore'],
            'microsoft': ['microsoft', 'office', 'outlook', 'azure', 'windows'],
            'google': ['google', 'gmail', 'youtube', 'chrome', 'android'],
            'amazon': ['amazon', 'aws', 'prime'],
            'paypal': ['paypal'],
            'facebook': ['facebook', 'meta'],
            'twitter': ['twitter', 'x'],
            'instagram': ['instagram'],
            'netflix': ['netflix'],
            'spotify': ['spotify'],
            'uber': ['uber'],
            'airbnb': ['airbnb']
        }
        
        # Extract domain parts for analysis
        domain_parts = domain.split('.')
        main_domain = domain_parts[0] if domain_parts else ''
        
        # Check for brand impersonation
        for brand, keywords in legitimate_brands.items():
            for keyword in keywords:
                if keyword in main_domain.lower():
                    # Check if it's suspiciously similar to legitimate brand domains
                    similarity_score = SequenceMatcher(None, main_domain.lower(), keyword).ratio()
                    
                    # If similarity is high but not exact, it might be impersonation
                    if similarity_score > 0.7 and main_domain.lower() != keyword:
                        if result['safety_rating'] == 'safe':
                            result['safety_rating'] = 'warning'
                        result['warnings'].append(f'Potential {brand} impersonation')
                        result['details'].append(f'Domain "{main_domain}" suspiciously similar to "{keyword}" (similarity: {similarity_score:.2f})')
                    
                    # Check for common phishing patterns
                    phishing_patterns = [
                        f'{keyword}-security', f'{keyword}-support', f'{keyword}-help',
                        f'{keyword}-update', f'{keyword}-verify', f'{keyword}-login',
                        f'{keyword}-account', f'{keyword}-billing', f'{keyword}-payment',
                        f'secure-{keyword}', f'login-{keyword}', f'verify-{keyword}',
                        f'br-{keyword}', f'us-{keyword}', f'uk-{keyword}', f'ca-{keyword}'
                    ]
                    
                    for pattern in phishing_patterns:
                        if pattern in main_domain.lower():
                            result['safety_rating'] = 'danger'
                            result['is_safe'] = False
                            result['threats'].append(f'Phishing pattern detected: {pattern}')
                            result['details'].append(f'Domain uses common phishing pattern "{pattern}" to impersonate {brand}')
                            break
        
        # Check for suspicious patterns in domain
        suspicious_patterns = [
            'malware', 'virus', 'trojan', 'phishing', 'fake', 'scam',
            'botnet', 'c2', 'command-and-control', 'exploit', 'payload',
            'hack', 'crack', 'steal', 'fraud', 'suspicious', 'malicious',
            'security', 'support', 'help', 'update', 'verify', 'login',
            'account', 'billing', 'payment', 'secure', 'official'
        ]
        
        for pattern in suspicious_patterns:
            if pattern in domain:
                if result['safety_rating'] == 'safe':
                    result['safety_rating'] = 'warning'
                result['warnings'].append(f'Suspicious keyword: "{pattern}"')
                result['details'].append(f'Domain contains suspicious keyword "{pattern}"')
        
        # Check for suspicious TLDs
        suspicious_tlds = ['.onion', '.bit', '.tk', '.ml', '.ga', '.cf', '.ru', '.cn']
        for tld in suspicious_tlds:
            if domain.endswith(tld):
                if result['safety_rating'] == 'safe':
                    result['safety_rating'] = 'warning'
                result['warnings'].append(f'Suspicious TLD: {tld}')
                result['details'].append(f'Domain uses suspicious top-level domain {tld}')
        
        # Check for IP addresses (often suspicious)
        ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if re.match(ip_pattern, domain):
            if result['safety_rating'] == 'safe':
                result['safety_rating'] = 'warning'
            result['warnings'].append('Direct IP address')
            result['details'].append('URL uses direct IP address instead of domain name')
        
        # Malware hosting / scam download patterns (URL only)
        download_indicators = ['download', 'setup', 'installer', 'update', 'patch', 'crack', 'keygen']
        ext_indicators = ['.exe', '.apk', '.msi', '.bat', '.ps1', '.js', '.scr']
        if any(k in path.lower() for k in download_indicators) or any(path.lower().endswith(ext) for ext in ext_indicators):
            if result['safety_rating'] == 'safe':
                result['safety_rating'] = 'warning'
            result['warnings'].append('Executable download pattern')
            result['details'].append('URL path resembles software download/installer')

        # Check for suspicious URL structure
        if len(domain) > 50:  # Very long domains are often suspicious
            if result['safety_rating'] == 'safe':
                result['safety_rating'] = 'warning'
            result['warnings'].append('Unusually long domain name')
            result['details'].append('Domain name is unusually long, which can indicate suspicious activity')
        
        # Check for multiple subdomains (potential evasion)
        subdomain_count = len(domain.split('.')) - 2  # Subtract domain and TLD
        if subdomain_count > 3:
            if result['safety_rating'] == 'safe':
                result['safety_rating'] = 'warning'
            result['warnings'].append('Multiple subdomains')
            result['details'].append(f'Domain has {subdomain_count} subdomains, which can indicate evasion attempts')
        
        # Check for suspicious characters
        suspicious_chars = ['-', '_', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9']
        char_count = sum(1 for char in domain if char in suspicious_chars)
        if char_count > len(domain) * 0.5:  # More than 50% suspicious characters
            if result['safety_rating'] == 'safe':
                result['safety_rating'] = 'warning'
            result['warnings'].append('High ratio of suspicious characters')
            result['details'].append('Domain contains many numbers and special characters')
        
        # Check for typosquatting patterns
        typosquatting_patterns = [
            r'[a-z]+[0-9]+[a-z]+',  # Mixed letters and numbers
            r'[0-9]+[a-z]+[0-9]+',  # Numbers around letters
            r'[a-z]+-[a-z]+-[a-z]+',  # Multiple hyphens
        ]
        
        for pattern in typosquatting_patterns:
            if re.search(pattern, main_domain):
                if result['safety_rating'] == 'safe':
                    result['safety_rating'] = 'warning'
                result['warnings'].append('Typosquatting pattern detected')
                result['details'].append(f'Domain uses typosquatting pattern: {pattern}')
        
        # Check for recently registered domains (simulated)
        # In a real implementation, you'd check WHOIS data
        if any(char.isdigit() for char in main_domain) and len(main_domain) > 10:
            if result['safety_rating'] == 'safe':
                result['safety_rating'] = 'warning'
            result['warnings'].append('Potentially recently registered domain')
            result['details'].append('Domain contains numbers and is long, suggesting recent registration')
        
        # Optional live fetch for defacement and content-based checks
        fetched = None
        if fetch:
            if requests is None:
                result['warnings'].append('Live fetch unavailable (requests module not installed)')
                result['details'].append('Install requests module for live page content analysis')
            else:
                try:
                    # Lightweight fetch with strict limits
                    headers = {'User-Agent': 'ThreatMain-URL-Analyzer/1.0'}
                    resp = requests.get(url, headers=headers, timeout=5, allow_redirects=True, stream=True)
                    # Read up to 200 KB
                    content = resp.raw.read(200_000, decode_content=True) if hasattr(resp, 'raw') else resp.content[:200_000]
                    ct = resp.headers.get('Content-Type','').lower()
                    fetched = {
                        'status_code': int(resp.status_code),
                        'content_type': ct,
                        'server': resp.headers.get('Server'),
                        'content_sample_len': len(content or b''),
                    }

                    # Basic HTML extraction
                    text = ''
                    if isinstance(content, bytes):
                        try:
                            text = content.decode('utf-8', 'ignore')
                        except Exception:
                            text = ''
                    else:
                        text = str(content or '')

                    # Defacement heuristics
                    deface_terms = [
                        'hacked by', 'defaced by', 'owned by', 'pwned by', 'defacement',
                        'we are legion', 'anonymous', 'free palestine', 'sqlmap', 'rooted by'
                    ]
                    if 'text/html' in ct or '<html' in text.lower():
                        low = text.lower()
                        if any(term in low for term in deface_terms):
                            result['safety_rating'] = 'danger'
                            result['is_safe'] = False
                            result['primary_category'] = 'defacement'
                            result['categories'].append('defacement')
                            result['threats'].append('Defacement indicators on page')
                            result['details'].append('Page content contains defacement phrases')

                        # Extremely minimal content with single banner or oversized heading
                        if len(low) < 2000 and (low.count('<h1') >= 1 or 'hacked' in low):
                            if result['primary_category'] == 'benign':
                                result['primary_category'] = 'defacement'
                                result['categories'].append('defacement')
                            if result['safety_rating'] != 'danger':
                                result['safety_rating'] = 'warning'
                            result['warnings'].append('Minimal page content typical of defacements')

                    # Content-based malware lure checks
                    lure_terms = ['download crack', 'free keygen', 'serial key', 'no survey', 'latest hack']
                    if any(t in (text.lower() if text else '') for t in lure_terms):
                        result['safety_rating'] = 'danger'
                        result['is_safe'] = False
                        result['primary_category'] = 'malware'
                        if 'malware' not in result['categories']:
                            result['categories'].append('malware')
                        result['threats'].append('Malware lure content')

                    result['fetched'] = fetched
                except Exception as e:
                    result['warnings'].append('Live fetch failed')
                    result['details'].append(f'Fetch error: {str(e)}')

        # Derive primary category from threats if not set by fetch
        if result['primary_category'] == 'benign':
            if any('Phishing' in t or 'phishing' in t for t in result['threats']) or any('impersonation' in w for w in result['warnings']):
                result['primary_category'] = 'phishing'
                if 'phishing' not in result['categories']:
                    result['categories'].append('phishing')
            elif any('Executable download' in w for w in result['warnings']):
                result['primary_category'] = 'malware'
                if 'malware' not in result['categories']:
                    result['categories'].append('malware')

        # Add general safety information
        if result['safety_rating'] == 'safe':
            result['details'].append('No obvious threats detected')
            result['details'].append('Domain appears to be legitimate')
        elif result['safety_rating'] == 'warning':
            result['details'].append('Some suspicious patterns detected - proceed with caution')
        else:  # danger
            result['details'].append('Multiple threats detected - avoid this URL')
        
        # Add timestamp
        result['analyzed_at'] = time.time()
        
        return jsonify(result)
        
    except Exception as e:
        return jsonify({'status': 'error', 'error': f'URL analysis failed: {str(e)}'}), 500


@app.route('/api/test_malicious', methods=['POST'])
def api_test_malicious():
    """Legacy endpoint for backward compatibility"""
    data = request.json or {}
    test_domain = data.get('domain', 'test-malware.com')
    
    # Create a fake malicious connection event
    fake_event = {
        'type': 'net_conn',
        'fd': 999,
        'laddr': {'ip': '127.0.0.1', 'port': 12345},
        'raddr': {'ip': '192.168.1.100', 'port': 80},
        'status': 'ESTABLISHED',
        'pid': 1234,
        'timestamp': time.time(),
        'remote_hostname': test_domain,
        'is_suspicious': True,
        'suspicious_reason': f'🚨 Test malicious domain: {test_domain}',
        'is_browsing': True
    }
    
    # Add to event queue
    event_q.put(fake_event)
    
    return jsonify({'status': 'ok', 'message': f'Test malicious connection to {test_domain} added'})


@app.route('/chatbot/analyze', methods=['POST'])
def chatbot_analyze():
    """Analyze user query and provide threat intelligence response with simple categories and clear mitigation steps"""
    data = request.json or {}
    message = data.get('message', '').strip()
    
    if not message:
        return jsonify({
            'message': 'Please describe the threat or ask a question.',
            'classification': 'Benign',
            'severity': 'Low',
            'mitigation': 'No action needed.'
        })
    
    message_lower = message.lower()
    
    # Threat classification rules - Simple categories only
    response = {
        'message': '',
        'classification': 'Benign',
        'severity': 'Low',
        'mitigation': ''
    }
    
    # Classification: Malware
    malware_indicators = ['malware', 'virus', 'trojan', 'ransomware', 'spyware', 'backdoor', 'rootkit', 'infected', 'malicious file', 'harmful']
    if any(ind in message_lower for ind in malware_indicators):
        response['classification'] = 'Malware'
        if any(word in message_lower for word in ['critical', 'urgent', 'ransomware', 'active', 'spreading']):
            response['severity'] = 'Critical'
            response['message'] = 'Malware detected. Immediate response needed.'
            response['mitigation'] = '1. Disconnect from network immediately. 2. Isolate the affected device. 3. Run full system scan. 4. Quarantine all suspicious files. 5. Check for encryption or data changes.'
        elif any(word in message_lower for word in ['suspicious', 'potential', 'possible', 'might']):
            response['severity'] = 'Medium'
            response['message'] = 'Possible malware threat detected.'
            response['mitigation'] = '1. Scan the file or system immediately. 2. Quarantine suspicious items. 3. Check process monitor for unusual activity. 4. Review recent file changes. 5. Monitor system behavior.'
        else:
            response['severity'] = 'High'
            response['message'] = 'Malware threat identified. Action required.'
            response['mitigation'] = '1. Run system scan. 2. Quarantine suspicious files. 3. Check for unusual processes. 4. Review system logs. 5. Update security tools.'
    
    # Classification: Test File (EICAR)
    elif any(word in message_lower for word in ['eicar', 'test file', 'test virus', 'test signature']):
        response['classification'] = 'Test File (EICAR)'
        response['severity'] = 'Low'
        response['message'] = 'EICAR test file detected. This is safe - used for testing security tools.'
        response['mitigation'] = '1. No action needed - this is a test file. 2. It is designed to be detected by antivirus software. 3. Safe to delete if not needed. 4. Verify detection is working correctly.'
    
    # Classification: Network Threat
    elif any(word in message_lower for word in ['network', 'connection', 'traffic', 'firewall', 'port', 'remote', 'unauthorized', 'breach', 'intrusion']):
        response['classification'] = 'Network Threat'
        if any(word in message_lower for word in ['breach', 'hack', 'intrusion', 'unauthorized', 'attack']):
            response['severity'] = 'Critical'
            response['message'] = 'Network security breach detected. Urgent action required.'
            response['mitigation'] = '1. Disconnect from network immediately. 2. Block suspicious IP addresses. 3. Review firewall logs. 4. Check for data exfiltration. 5. Contact security team.'
        elif any(word in message_lower for word in ['suspicious', 'unusual', 'unexpected', 'strange']):
            response['severity'] = 'High'
            response['message'] = 'Suspicious network activity detected.'
            response['mitigation'] = '1. Check network monitor for details. 2. Verify remote hostnames. 3. Block suspicious connections. 4. Review firewall rules. 5. Monitor traffic patterns.'
        else:
            response['severity'] = 'Medium'
            response['message'] = 'Network-related security concern identified.'
            response['mitigation'] = '1. Review network connections. 2. Check for unusual traffic. 3. Verify remote addresses. 4. Monitor connection patterns. 5. Update firewall rules if needed.'
    
    # Classification: Suspicious Behavior
    elif any(word in message_lower for word in ['suspicious', 'unusual', 'weird', 'strange', 'anomaly', 'odd', 'unexpected', 'abnormal', 'process', 'executable', 'script', 'powershell', 'cmd']):
        response['classification'] = 'Suspicious Behavior'
        if any(word in message_lower for word in ['critical', 'urgent', 'immediate', 'threat', 'danger']):
            response['severity'] = 'Critical'
            response['message'] = 'Critical suspicious behavior detected. Immediate investigation needed.'
            response['mitigation'] = '1. Stop the suspicious process immediately. 2. Isolate the system. 3. Capture process details. 4. Check system logs. 5. Review all recent activity.'
        elif any(word in message_lower for word in ['high', 'serious', 'malicious', 'dangerous']):
            response['severity'] = 'High'
            response['message'] = 'High-risk suspicious behavior identified.'
            response['mitigation'] = '1. Review process monitor for details. 2. Check CPU and memory usage. 3. Verify process signatures. 4. Terminate suspicious processes. 5. Scan system for threats.'
        elif any(word in message_lower for word in ['might', 'could', 'possibly', 'potential']):
            response['severity'] = 'Medium'
            response['message'] = 'Possible suspicious behavior detected.'
            response['mitigation'] = '1. Monitor the behavior closely. 2. Check process details. 3. Review system activity. 4. Run system scan. 5. Document findings.'
        else:
            response['severity'] = 'Medium'
            response['message'] = 'Suspicious behavior identified.'
            response['mitigation'] = '1. Check process monitor. 2. Review system activity. 3. Monitor resource usage. 4. Run security scan. 5. Document the behavior.'
    
    # Classification: Benign (default for general queries)
    elif any(word in message_lower for word in ['help', 'how', 'what', 'explain', 'guide', 'scan', 'check', 'analyze', 'test']):
        response['classification'] = 'Benign'
        response['severity'] = 'Low'
        response['message'] = 'General security query. Here\'s how to proceed.'
        if 'scan' in message_lower or 'file' in message_lower:
            response['mitigation'] = '1. Use the File Scanner page to upload files. 2. Wait for scan results. 3. Review YARA matches and heuristics. 4. Quarantine if threats found. 5. Check incident logs.'
        elif 'url' in message_lower or 'website' in message_lower or 'link' in message_lower:
            response['mitigation'] = '1. Use the URL Safety Test page. 2. Enter the website address. 3. Review safety rating and threats. 4. Check domain reputation. 5. Avoid suspicious URLs.'
        elif 'help' in message_lower or 'how' in message_lower:
            response['mitigation'] = '1. Use File Scanner for file analysis. 2. Use URL Safety Test for websites. 3. Monitor real-time dashboard. 4. Review stored incidents. 5. Ask me specific questions.'
        else:
            response['mitigation'] = '1. Monitor system activity. 2. Review real-time events. 3. Check incident logs. 4. Use scanning tools. 5. Stay vigilant for threats.'
    
    # Default: Benign
    else:
        response['classification'] = 'Benign'
        response['severity'] = 'Low'
        response['message'] = 'No immediate threat detected. General security recommendation.'
        response['mitigation'] = '1. Monitor system regularly. 2. Keep security tools updated. 3. Review incident logs. 4. Run periodic scans. 5. Follow security best practices.'
    
    # Add context if incidents exist
    if len(INCIDENTS) > 0:
        response['message'] += f' Note: {len(INCIDENTS)} stored incident(s) found that may be related.'
    
    return jsonify(response)


@app.route('/api/ttpxhunter/extract', methods=['POST'])
def api_ttpxhunter_extract():
    """Extract TTPs from uploaded file or text input"""
    try:
        from detection.ttpxhunter_integration import (
            extract_ttps_from_file, 
            extract_ttps_from_text,
            extract_text_from_file,
            TTPXHunterError,
            check_ttp_dependencies
        )
    except ImportError as e:
        return jsonify({
            'status': 'error',
            'error': f'TTPXHunter module not available: {str(e)}'
        }), 500
    
    data = request.form if request.form else (request.json or {})
    
    # Check for file upload
    if 'file' in request.files:
        file = request.files['file']
        if file and file.filename:
            try:
                # Save uploaded file temporarily
                filename = file.filename
                safe_name = filename.replace('..', '_').replace('/', '_').replace('\\', '_')
                temp_path = UPLOAD_DIR / safe_name
                ensure_upload_dir()
                file.save(str(temp_path))
                
                # Extract TTPs
                min_confidence = float(data.get('min_confidence', 0.01))
                result = extract_ttps_from_file(str(temp_path), min_confidence)
                
                # Clean up temp file (optional - could keep for review)
                # os.remove(str(temp_path))
                
                return jsonify(result)
            except TTPXHunterError as e:
                return jsonify({
                    'status': 'error',
                    'error': str(e)
                }), 400
            except Exception as e:
                return jsonify({
                    'status': 'error',
                    'error': f'File processing failed: {str(e)}'
                }), 500
    
    # Check for text input
    text = data.get('text', '') or (request.json or {}).get('text', '')
    if text:
        try:
            from detection.ttpxhunter_integration import extract_ttps_from_text, TTPXHunterError
            min_confidence = float(data.get('min_confidence', 0.01))
            ttps = extract_ttps_from_text(text, min_confidence)
            
            return jsonify({
                'status': 'success',
                'text_length': len(text),
                'ttps': ttps,
                'total_ttps': sum(t['count'] for t in ttps)
            })
        except TTPXHunterError as e:
            return jsonify({
                'status': 'error',
                'error': str(e)
            }), 400
        except Exception as e:
            return jsonify({
                'status': 'error',
                'error': f'Text processing failed: {str(e)}'
            }), 500
    
    return jsonify({
        'status': 'error',
        'error': 'No file or text provided'
    }), 400


@app.route('/api/ttpxhunter/status', methods=['GET'])
def api_ttpxhunter_status():
    """Check TTPXHunter dependencies and model status"""
    try:
        from detection.ttpxhunter_integration import check_ttp_dependencies, load_ttp_model, TTPXHunterError
    except ImportError as e:
        return jsonify({
            'status': 'error',
            'error': f'TTPXHunter module not available: {str(e)}',
            'dependencies': {}
        }), 500
    
    try:
        deps = check_ttp_dependencies()
        
        # Try to load model if not loaded
        model_available = False
        model_error = None
        if deps.get('transformers'):
            try:
                load_ttp_model()
                model_available = True
            except TTPXHunterError as e:
                model_error = str(e)
        
        return jsonify({
            'status': 'ok',
            'dependencies': deps,
            'model_available': model_available,
            'model_error': model_error
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'error': f'Status check failed: {str(e)}',
            'dependencies': {}
        }), 500


@app.route('/api/ttpxhunter/download_report', methods=['POST'])
def api_ttpxhunter_download_report():
    """Generate and download TTP extraction report"""
    try:
        from detection.ttpxhunter_integration import generate_ttp_report, TTPXHunterError
        from flask import Response
    except ImportError as e:
        return jsonify({
            'status': 'error',
            'error': f'TTPXHunter module not available: {str(e)}'
        }), 500
    
    try:
        data = request.json or {}
        result_data = data.get('result_data')
        report_format = data.get('format', 'txt').lower()
        
        if not result_data:
            return jsonify({
                'status': 'error',
                'error': 'No result data provided'
            }), 400
        
        # Generate report
        report_content = generate_ttp_report(result_data, format=report_format)
        
        # Determine MIME type and file extension
        mime_types = {
            'txt': 'text/plain',
            'json': 'application/json',
            'html': 'text/html',
            'csv': 'text/csv'
        }
        
        file_extensions = {
            'txt': '.txt',
            'json': '.json',
            'html': '.html',
            'csv': '.csv'
        }
        
        mime_type = mime_types.get(report_format, 'text/plain')
        file_ext = file_extensions.get(report_format, '.txt')
        
        # Generate filename
        source_file = result_data.get('file', 'extraction')
        timestamp = time.strftime('%Y%m%d_%H%M%S')
        filename = f"TTP_Report_{source_file}_{timestamp}{file_ext}".replace(' ', '_').replace('/', '_')
        
        # Return as downloadable file
        return Response(
            report_content,
            mimetype=mime_type,
            headers={
                'Content-Disposition': f'attachment; filename="{filename}"',
                'Content-Type': f'{mime_type}; charset=utf-8'
            }
        )
        
    except TTPXHunterError as e:
        return jsonify({
            'status': 'error',
            'error': str(e)
        }), 400
    except Exception as e:
        return jsonify({
            'status': 'error',
            'error': f'Report generation failed: {str(e)}'
        }), 500


if __name__ == '__main__':
    # ensure static exists
    os.makedirs('static', exist_ok=True)
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    print('Starting Adaptive Unified Real-time Analyzer on http://127.0.0.1:5000')
    app.run(debug=True, port=5000)
