
import os, re


MAGIC_SIGNATURES = {
    b'\x4d\x5a': 'Windows PE Executable (MZ)',
    b'\x7fELF': 'Linux ELF Executable',
    b'\xca\xfe\xba\xbe': 'Java Class File',
    b'PK\x03\x04': 'ZIP Archive (could be JAR/APK/DOCX)',
    b'\x25PDF': 'PDF Document',
    b'#!/': 'Shell Script (shebang)',
    b'#!python': 'Python Script',
    b'\xff\xd8\xff': 'JPEG Image',
    b'\x89PNG': 'PNG Image',
    b'GIF8': 'GIF Image',
    b'<script': 'Embedded Script Tag',
    b'<?php': 'PHP Script',
    b'<%': 'JSP/ASP Script',
}

DANGEROUS_EXTENSIONS = {
    '.exe', '.bat', '.cmd', '.com', '.scr', '.pif', '.vbs', '.vbe',
    '.js', '.jse', '.wsf', '.wsh', '.ps1', '.psm1', '.psd1',
    '.hta', '.jar', '.msi', '.dll', '.sys', '.drv', '.cpl',
    '.reg', '.inf', '.lnk', '.url', '.ade', '.adp',
}

DOUBLE_EXTENSION_PATTERN = re.compile(
    r'\.(jpg|jpeg|png|gif|pdf|txt|doc|docx|xls|xlsx)\.(exe|bat|cmd|vbs|ps1|scr|pif|jar|com)$',
    re.IGNORECASE
)

SUSPICIOUS_STRINGS = [
    (b'cmd.exe', 'References cmd.exe'),
    (b'powershell', 'References PowerShell'),
    (b'/bin/sh', 'References /bin/sh shell'),
    (b'/etc/passwd', 'Targets /etc/passwd'),
    (b'base64_decode', 'Base64 decode call (PHP)'),
    (b'eval(', 'Dynamic code execution (eval)'),
    (b'exec(', 'Shell exec function'),
    (b'system(', 'System call function'),
    (b'CreateRemoteThread', 'Windows injection API'),
    (b'VirtualAlloc', 'Memory allocation (common in shellcode)'),
    (b'WScript.Shell', 'WScript Shell (VBS/Windows)'),
    (b'HKEY_LOCAL_MACHINE', 'Registry manipulation'),
    (b'netstat', 'Network recon command'),
    (b'mimikatz', 'Credential dumping tool reference'),
    (b'meterpreter', 'Metasploit payload reference'),
    (b'reverse_shell', 'Reverse shell reference'),
    (b'wget http', 'Remote file download'),
    (b'curl http', 'Remote file download'),
    (b'nc -e', 'Netcat execute flag'),
]


def _detect_magic(data):
    for sig, desc in MAGIC_SIGNATURES.items():
        if data[:len(sig)].lower() == sig.lower() or data[:len(sig)] == sig:
            return desc
    return None


def scan_file_anomaly(filepath, original_filename):
    filename = original_filename
    _, ext = os.path.splitext(filename)
    ext_lower = ext.lower()
    flags = []
    risk_score = 0


    if DOUBLE_EXTENSION_PATTERN.search(filename):
        flags.append({
            "type": "Double Extension",
            "detail": f"Suspicious double extension detected: '{filename}'",
            "severity": "CRITICAL",
        })
        risk_score += 40

   
    if ext_lower in DANGEROUS_EXTENSIONS:
        flags.append({
            "type": "Dangerous Extension",
            "detail": f"Extension '{ext_lower}' is associated with executable/script files",
            "severity": "HIGH",
        })
        risk_score += 25


    try:
        with open(filepath, 'rb') as f:
            header = f.read(512)
        magic_desc = _detect_magic(header)
        if magic_desc:
           
            image_exts = {'.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp'}
            doc_exts = {'.txt', '.pdf', '.doc', '.docx'}
            if ext_lower in image_exts and 'Executable' in magic_desc:
                flags.append({
                    "type": "Magic Byte Mismatch",
                    "detail": f"File has image extension but magic bytes indicate: {magic_desc}",
                    "severity": "CRITICAL",
                })
                risk_score += 50
            elif ext_lower in doc_exts and 'Executable' in magic_desc:
                flags.append({
                    "type": "Magic Byte Mismatch",
                    "detail": f"File has document extension but magic bytes indicate: {magic_desc}",
                    "severity": "CRITICAL",
                })
                risk_score += 50
            else:
                flags.append({
                    "type": "File Signature",
                    "detail": f"Detected: {magic_desc}",
                    "severity": "INFO",
                })

       
        found_strings = []
        with open(filepath, 'rb') as f:
            content = f.read(1024 * 1024) 
        for pattern, description in SUSPICIOUS_STRINGS:
            if pattern.lower() in content.lower():
                found_strings.append(description)
                risk_score += 10

        if found_strings:
            flags.append({
                "type": "Suspicious Strings",
                "detail": "; ".join(found_strings[:10]),
                "severity": "HIGH",
            })

      
        entropy = _calc_entropy(content[:4096])
        if entropy > 7.2:
            flags.append({
                "type": "High Entropy",
                "detail": f"Entropy: {entropy:.2f}/8.0 — file may be packed, encrypted or obfuscated",
                "severity": "MEDIUM",
            })
            risk_score += 15

    except Exception as e:
        flags.append({"type": "Scan Error", "detail": str(e), "severity": "INFO"})

    risk_score = min(100, risk_score)
    if risk_score >= 70:
        verdict = "MALICIOUS"
    elif risk_score >= 35:
        verdict = "SUSPICIOUS"
    elif risk_score > 0:
        verdict = "LOW RISK"
    else:
        verdict = "CLEAN"

    return {
        "filename": filename,
        "extension": ext_lower,
        "verdict": verdict,
        "risk_score": risk_score,
        "flag_count": len(flags),
        "flags": flags,
        "file_size": os.path.getsize(filepath),
    }


def _calc_entropy(data):
    if not data:
        return 0.0
    import math
    from collections import Counter
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy
