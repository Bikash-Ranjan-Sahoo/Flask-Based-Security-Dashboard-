
import hashlib, os, json
from datetime import datetime

HASH_STORE = 'reports/log_hashes.json'

def _hash_file(path):
    sha256 = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            sha256.update(chunk)
    return sha256.hexdigest()

def _line_hashes(path):
    """Hash each line individually for granular tampering detection."""
    line_hashes = []
    with open(path, 'r', errors='replace') as f:
        for line in f:
            line_hashes.append(hashlib.md5(line.encode()).hexdigest())
    return line_hashes

def verify_log_integrity(path, action):
    filename = os.path.basename(path)
    store = {}
    if os.path.exists(HASH_STORE):
        with open(HASH_STORE) as f:
            try: store = json.load(f)
            except: store = {}

    if action == 'seal':
        file_hash = _hash_file(path)
        line_hashes = _line_hashes(path)
        line_count = len(line_hashes)
        store[filename] = {
            'sha256': file_hash,
            'line_count': line_count,
            'line_hashes': line_hashes,
            'sealed_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'size': os.path.getsize(path),
        }
        with open(HASH_STORE, 'w') as f:
            json.dump(store, f, indent=2)
        return {
            'status': 'SEALED',
            'filename': filename,
            'sha256': file_hash,
            'line_count': line_count,
            'size': os.path.getsize(path),
            'sealed_at': store[filename]['sealed_at'],
            'message': f"Log sealed. SHA-256 fingerprint stored for {line_count} lines.",
        }

    elif action == 'verify':
        if filename not in store:
            return {
                'status': 'NO_SEAL',
                'filename': filename,
                'message': 'No seal found for this log file. Seal it first.',
            }
        original = store[filename]
        current_hash = _hash_file(path)
        current_lines = _line_hashes(path)
        current_size = os.path.getsize(path)

        if original['sha256'] == current_hash:
            return {
                'status': 'INTACT',
                'filename': filename,
                'sealed_at': original['sealed_at'],
                'verified_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'sha256_match': True,
                'line_count_match': True,
                'original_lines': original['line_count'],
                'current_lines': len(current_lines),
                'message': 'Log file is INTACT. No modifications detected.',
                'changed_lines': [],
            }

        changed_lines = []
        orig_lh = original.get('line_hashes', [])
        min_len = min(len(orig_lh), len(current_lines))
        for i in range(min_len):
            if orig_lh[i] != current_lines[i]:
                changed_lines.append(i + 1)
        added = len(current_lines) - len(orig_lh)

        return {
            'status': 'TAMPERED',
            'filename': filename,
            'sealed_at': original['sealed_at'],
            'verified_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'sha256_match': False,
            'original_hash': original['sha256'],
            'current_hash': current_hash,
            'original_size': original['size'],
            'current_size': current_size,
            'original_lines': original['line_count'],
            'current_lines': len(current_lines),
            'changed_line_numbers': changed_lines[:20],
            'lines_added_or_removed': added,
            'message': f"Log file TAMPERED! {len(changed_lines)} line(s) modified, {abs(added)} line(s) added/removed.",
        }
