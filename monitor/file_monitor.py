# monitor/file_monitor.py
import os, time, threading, queue, sys
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

DEFAULT_DIRS = []

def default_watch_paths():
    paths = set()
    home = os.path.expanduser("~")
    # Cross-platform sensible defaults
    for p in ["Downloads", "Desktop", "Documents"]:
        full = os.path.join(home, p)
        if os.path.isdir(full):
            paths.add(full)
    # temp dirs
    for p in ["/tmp", "/var/tmp"]:
        if os.path.isdir(p):
            paths.add(p)
    # Windows temp
    win_tmp = os.environ.get("TEMP") or os.environ.get("TMP")
    if win_tmp and os.path.isdir(win_tmp):
        paths.add(win_tmp)
    return sorted(paths)

class _Handler(FileSystemEventHandler):
    def __init__(self, out_queue):
        self.out_queue = out_queue
        self._download_indicators = ['.crdownload', '.part', '.tmp', '.download']
        self._recent_files = {}  # Track files being downloaded

    def _is_download(self, path):
        """Check if file is likely a download based on path/name patterns"""
        path_lower = path.lower()
        
        # Exclude project files and development files from download detection
        excluded_patterns = [
            'app.py', 'main.py', 'run_', 'setup.py', 'requirements.txt',
            'config.json', '.git', 'venv', '__pycache__', '.pyc',
            'node_modules', 'package.json', 'yarn.lock', 'pom.xml',
            'manage.py', 'wsgi.py', 'settings.py', '__init__.py'
        ]
        if any(pattern in path_lower for pattern in excluded_patterns):
            return False
        
        # Exclude if in project directories (not actual Downloads folder)
        project_dirs = ['project', 'workspace', 'code', 'src', 'app', 'backend', 'frontend']
        path_parts = path_lower.replace('\\', '/').split('/')
        # If path contains project directory indicators, exclude it
        if any(proj_dir in path_lower for proj_dir in project_dirs):
            # Only exclude if it's clearly a project structure, not just a folder name
            if any(part in project_dirs for part in path_parts):
                return False
        
        # Check for download indicators in filename/extensions
        if any(ind in path_lower for ind in self._download_indicators):
            return True
        
        # Check if in Downloads folder (but be more specific)
        # Only match if "downloads" appears as a folder name, not just in path
        if 'download' in path_lower:
            # Check if it's actually in a Downloads folder (user's Downloads directory)
            # Exclude if it's in a project subdirectory
            downloads_index = path_lower.find('downloads')
            if downloads_index >= 0:
                # Check if it's followed by a path separator (indicating it's a folder)
                after_downloads = path_lower[downloads_index + len('downloads'):]
                if after_downloads.startswith(('\\', '/')) or downloads_index == 0:
                    # Make sure it's not in a project directory
                    before_downloads = path_lower[:downloads_index]
                    if not any(proj_dir in before_downloads for proj_dir in project_dirs):
                        return True
        
        # Check for browser temp extensions
        return False
    
    def _get_download_name(self, path):
        """Extract final download name from temp file"""
        # Remove temp extensions
        name = os.path.basename(path)
        for ext in self._download_indicators:
            if name.endswith(ext):
                return name[:-len(ext)]
        return name

    def on_created(self, event):
        if not event.is_directory:
            path = event.src_path
            is_download = self._is_download(path)
            ev = {
                "type": "file_event",
                "subtype": "file_created",
                "path": path,
                "timestamp": time.time(),
                "is_download": is_download,
                "download_name": self._get_download_name(path) if is_download else None
            }
            self.out_queue.put(ev)
            print(f'[FileMonitor] File created: {os.path.basename(path)} (download={is_download}, queue_size={self.out_queue.qsize()})')
            if is_download:
                self._recent_files[path] = time.time()

    def on_modified(self, event):
        if not event.is_directory:
            path = event.src_path
            is_download = self._is_download(path) or path in self._recent_files
            ev = {
                "type": "file_event",
                "subtype": "file_modified",
                "path": path,
                "timestamp": time.time(),
                "is_download": is_download,
                "download_name": self._get_download_name(path) if is_download else None
            }
            self.out_queue.put(ev)
            if is_download:
                self._recent_files[path] = time.time()
    
    def on_moved(self, event):
        """Detect when download completes (file renamed from .part/.tmp to final name)"""
        if not event.is_directory:
            # File moved/renamed - likely download completion
            if hasattr(event, 'dest_path'):
                ev = {
                    "type": "file_event",
                    "subtype": "download_completed",
                    "path": event.dest_path,
                    "timestamp": time.time(),
                    "is_download": True,
                    "download_name": os.path.basename(event.dest_path)
                }
                self.out_queue.put(ev)
                # Clean up tracking
                if event.src_path in self._recent_files:
                    del self._recent_files[event.src_path]

class FileMonitor(threading.Thread):
    def __init__(self, out_queue: queue.Queue, paths=None):
        super().__init__(daemon=True)
        self.out_queue = out_queue
        self.paths = paths or default_watch_paths()
        self._stop = threading.Event()
        self._observer = Observer()
        self._lock = threading.Lock()

    def run(self):
        handler = _Handler(self.out_queue)
        print(f'[FileMonitor] Starting to watch {len(self.paths)} path(s): {self.paths}')
        with self._lock:
            scheduled = 0
            for p in self.paths:
                try:
                    self._observer.schedule(handler, p, recursive=True)
                    scheduled += 1
                    print(f'[FileMonitor] Watching: {p}')
                except Exception as e:
                    print(f'[FileMonitor] Failed to watch {p}: {e}')
            self._observer.start()
            print(f'[FileMonitor] Observer started ({scheduled}/{len(self.paths)} paths scheduled)')
        try:
            while not self._stop.is_set():
                time.sleep(0.5)
        finally:
            self._observer.stop()
            self._observer.join()

    def stop(self):
        self._stop.set()

    def get_paths(self):
        with self._lock:
            return list(self.paths)

    def reconfigure_paths(self, new_paths):
        """Replace watched paths at runtime. Safe to call while running."""
        if not isinstance(new_paths, (list, tuple)):
            return False
        new_paths = [p for p in new_paths if isinstance(p, str) and os.path.isdir(p)]
        with self._lock:
            # stop current scheduling but keep thread running
            try:
                self._observer.unschedule_all()
            except Exception:
                pass
            self.paths = new_paths
            handler = _Handler(self.out_queue)
            for p in self.paths:
                try:
                    self._observer.schedule(handler, p, recursive=True)
                except Exception:
                    continue
        return True
