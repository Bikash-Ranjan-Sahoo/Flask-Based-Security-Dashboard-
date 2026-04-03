
import re
from collections import defaultdict
from datetime import datetime


PATTERNS = {
    "Brute Force": [
        r"Failed password",
        r"authentication failure",
        r"Invalid user",
        r"FAILED LOGIN",
        r"login.*failed",
    ],
    "SQL Injection": [
        r"(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|OR 1=1|--|\bxp_)",
        r"sql.*error",
        r"syntax.*sql",
    ],
    "XSS Attempt": [
        r"<script.*?>",
        r"javascript:",
        r"onerror=",
        r"onload=",
        r"alert\(",
    ],
    "Path Traversal": [
        r"\.\./",
        r"\.\.\\",
        r"%2e%2e",
        r"etc/passwd",
        r"etc/shadow",
    ],
    "Privilege Escalation": [
        r"sudo",
        r"su root",
        r"chmod 777",
        r"chown root",
        r"passwd.*root",
    ],
    "Suspicious Command": [
        r"wget\s+http",
        r"curl\s+http",
        r"nc\s+-",
        r"netcat",
        r"/bin/sh",
        r"/bin/bash.*-i",
        r"base64.*decode",
    ],
    "Rootkit / Malware": [
        r"rootkit",
        r"backdoor",
        r"reverse.?shell",
        r"meterpreter",
        r"metasploit",
    ],
    "Account Lockout": [
        r"account.*locked",
        r"too many.*attempts",
        r"locked out",
    ],
}

SEVERITY_MAP = {
    "Brute Force": "HIGH",
    "SQL Injection": "CRITICAL",
    "XSS Attempt": "MEDIUM",
    "Path Traversal": "HIGH",
    "Privilege Escalation": "CRITICAL",
    "Suspicious Command": "HIGH",
    "Rootkit / Malware": "CRITICAL",
    "Account Lockout": "MEDIUM",
}


def _extract_ip(line):
    match = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
    return match.group(1) if match else "Unknown"


def _extract_timestamp(line):
   
    patterns = [
        r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}",
        r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}",
        r"\d{2}/[A-Z][a-z]+/\d{4}:\d{2}:\d{2}:\d{2}",
    ]
    for p in patterns:
        m = re.search(p, line)
        if m:
            return m.group(0)
    return "N/A"


def analyze_log(filepath):
    try:
        with open(filepath, 'r', errors='replace') as f:
            lines = f.readlines()
    except Exception as e:
        return {"error": str(e)}

    total_lines = len(lines)
    threats = []
    ip_threat_count = defaultdict(int)
    type_count = defaultdict(int)
    failed_login_ips = defaultdict(int)

    for lineno, line in enumerate(lines, 1):
        line_stripped = line.strip()
        if not line_stripped:
            continue

    
        if re.search(r"Failed password|authentication failure|Invalid user", line, re.IGNORECASE):
            ip = _extract_ip(line)
            failed_login_ips[ip] += 1

        for threat_type, pattern_list in PATTERNS.items():
            for pat in pattern_list:
                if re.search(pat, line, re.IGNORECASE):
                    ip = _extract_ip(line)
                    ip_threat_count[ip] += 1
                    type_count[threat_type] += 1
                    threats.append({
                        "line_no": lineno,
                        "threat_type": threat_type,
                        "severity": SEVERITY_MAP.get(threat_type, "LOW"),
                        "ip": ip,
                        "timestamp": _extract_timestamp(line),
                        "snippet": line_stripped[:200],
                    })
                    break  

    brute_force_ips = {ip: cnt for ip, cnt in failed_login_ips.items() if cnt >= 5}

    critical = sum(1 for t in threats if t['severity'] == 'CRITICAL')
    high = sum(1 for t in threats if t['severity'] == 'HIGH')
    medium = sum(1 for t in threats if t['severity'] == 'MEDIUM')
    risk_score = min(100, critical * 15 + high * 7 + medium * 3 + len(brute_force_ips) * 10)

    if risk_score >= 70:
        risk_level = "CRITICAL"
    elif risk_score >= 40:
        risk_level = "HIGH"
    elif risk_score >= 15:
        risk_level = "MEDIUM"
    elif risk_score > 0:
        risk_level = "LOW"
    else:
        risk_level = "CLEAN"

    return {
        "total_lines": total_lines,
        "total_threats": len(threats),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "threat_breakdown": dict(type_count),
        "brute_force_ips": brute_force_ips,
        "top_offending_ips": dict(sorted(ip_threat_count.items(), key=lambda x: -x[1])[:10]),
        "threats": threats[:100],  # cap display at 100
        "summary": _generate_summary(risk_level, threats, brute_force_ips),
    }


def _generate_summary(risk_level, threats, bf_ips):
    if risk_level == "CLEAN":
        return "No threats detected. Log file appears clean."
    parts = []
    if bf_ips:
        parts.append(f"Brute-force activity detected from {len(bf_ips)} IP(s).")
    critical = [t for t in threats if t['severity'] == 'CRITICAL']
    if critical:
        types = list(set(t['threat_type'] for t in critical))
        parts.append(f"Critical threats: {', '.join(types)}.")
    parts.append(f"Total suspicious events: {len(threats)}.")
    return " ".join(parts)
