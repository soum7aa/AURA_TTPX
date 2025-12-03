#!/usr/bin/env python3
"""
Single-port launcher for Flask backend serving the web UI.
"""
import os
import sys

if __name__ == '__main__':
    print('Starting Adaptive Unified Real-time Analyzer on http://127.0.0.1:5000 ...')
    # Import and run app directly instead of using execv (Windows compatibility)
    import app
    
    # Check monitor status
    print(f'Process Monitor: {"running" if app.proc_monitor.is_alive() else "stopped"}')
    print(f'Network Monitor: {"running" if app.net_monitor.is_alive() else "stopped"}')
    print(f'File Monitor: {"running" if app.file_mon.is_alive() else "stopped"}')
    print('Connecting to http://127.0.0.1:5000')
    
    # Disable reloader to prevent monitor restart issues
    app.app.run(debug=True, port=5000, use_reloader=False)
