# mitigation/actions.py
import psutil
import shutil
import os
import time

class MitigationEngine:
    def __init__(self, quarantine_dir='quarantine'):
        self.quarantine_dir = quarantine_dir
        os.makedirs(self.quarantine_dir, exist_ok=True)

    def kill_process(self, pid):
        try:
            p = psutil.Process(int(pid))
            p.terminate()
            gone, alive = psutil.wait_procs([p], timeout=3)
            if alive:
                for proc in alive:
                    proc.kill()
            return {'status':'ok', 'action':'kill', 'pid': pid}
        except Exception as e:
            return {'status':'error', 'error': str(e)}

    def quarantine_file(self, path):
        try:
            if not path or not os.path.exists(path):
                return {'status':'error', 'error':'file not found'}
            base = os.path.basename(path)
            dest = os.path.join(self.quarantine_dir, f"{int(time.time())}_{base}")
            shutil.copy2(path, dest)
            return {'status':'ok', 'action':'quarantine', 'src': path, 'dest': dest}
        except Exception as e:
            return {'status':'error', 'error': str(e)}
    
    def block_download(self, path):
        """Delete/block a malicious downloaded file immediately"""
        try:
            if not path or not os.path.exists(path):
                return {'status':'error', 'error':'file not found'}
            
            # Try to get file info before deletion
            file_size = os.path.getsize(path) if os.path.exists(path) else 0
            file_name = os.path.basename(path)
            
            # Quarantine the file first (save copy for analysis)
            quarantine_result = self.quarantine_file(path)
            
            # Then delete the original
            try:
                os.remove(path)
                deleted = True
            except Exception as e:
                deleted = False
                delete_error = str(e)
            
            return {
                'status': 'ok' if deleted else 'partial',
                'action': 'block_download',
                'file': file_name,
                'size': file_size,
                'quarantined': quarantine_result.get('dest') if quarantine_result.get('status') == 'ok' else None,
                'deleted': deleted,
                'error': None if deleted else delete_error
            }
        except Exception as e:
            return {'status':'error', 'error': str(e)}

    def apply(self, action, **kwargs):
        if action=='kill_process':
            return self.kill_process(kwargs.get('pid'))
        if action=='quarantine_file':
            return self.quarantine_file(kwargs.get('path'))
        if action=='block_download':
            return self.block_download(kwargs.get('path'))
        return {'status':'error','error':'unknown action'}
