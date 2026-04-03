
import hashlib, os, json, stat
from datetime import datetime

BASELINE_FILE = 'reports/integrity_baseline.json'


def _hash_file(path):
    sha256 = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            sha256.update(chunk)
    return sha256.hexdigest()


def _file_meta(path):
    s = os.stat(path)
    return {
        "size": s.st_size,
        "modified": datetime.fromtimestamp(s.st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
        "permissions": oct(stat.S_IMODE(s.st_mode)),
        "sha256": _hash_file(path),
    }


def save_baseline(path):
    meta = _file_meta(path)
    baseline = {}
    if os.path.exists(BASELINE_FILE):
        with open(BASELINE_FILE) as f:
            try: baseline = json.load(f)
            except: baseline = {}
    filename = os.path.basename(path)
    baseline[filename] = meta
    baseline[filename]['baseline_time'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    with open(BASELINE_FILE, 'w') as f:
        json.dump(baseline, f, indent=2)
    return {
        "status": "BASELINE_SAVED",
        "filename": filename,
        "sha256": meta['sha256'],
        "size": meta['size'],
        "modified": meta['modified'],
        "permissions": meta['permissions'],
        "message": f"Baseline saved for '{filename}'. Run 'Check Integrity' later to detect changes.",
    }


def check_integrity(path):
    filename = os.path.basename(path)
    baseline = {}
    if os.path.exists(BASELINE_FILE):
        with open(BASELINE_FILE) as f:
            try: baseline = json.load(f)
            except: baseline = {}

    if filename not in baseline:
        return {
            "status": "NO_BASELINE",
            "filename": filename,
            "message": "No baseline found for this file. Save a baseline first.",
        }

    original = baseline[filename]
    current = _file_meta(path)
    changes = []

    if original['sha256'] != current['sha256']:
        changes.append({
            "field": "SHA-256 Hash",
            "original": original['sha256'],
            "current": current['sha256'],
            "severity": "CRITICAL",
        })
    if original['size'] != current['size']:
        changes.append({
            "field": "File Size",
            "original": f"{original['size']} bytes",
            "current": f"{current['size']} bytes",
            "severity": "HIGH",
        })
    if original['modified'] != current['modified']:
        changes.append({
            "field": "Modified Time",
            "original": original['modified'],
            "current": current['modified'],
            "severity": "MEDIUM",
        })
    if original['permissions'] != current['permissions']:
        changes.append({
            "field": "Permissions",
            "original": original['permissions'],
            "current": current['permissions'],
            "severity": "MEDIUM",
        })

    status = "TAMPERED" if changes else "CLEAN"
    return {
        "status": status,
        "filename": filename,
        "baseline_time": original.get('baseline_time', 'Unknown'),
        "check_time": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        "current_hash": current['sha256'],
        "original_hash": original['sha256'],
        "current_size": current['size'],
        "changes": changes,
        "change_count": len(changes),
        "message": f"File has been TAMPERED — {len(changes)} change(s) detected!" if changes else "File integrity verified. No changes detected.",
    }
