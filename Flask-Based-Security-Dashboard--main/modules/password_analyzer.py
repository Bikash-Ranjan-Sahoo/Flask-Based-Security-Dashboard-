
import re, math
from collections import Counter

COMMON_PASSWORDS = {
    'password','123456','password1','12345678','qwerty','abc123','monkey','1234567',
    'letmein','trustno1','dragon','baseball','iloveyou','master','sunshine','ashley',
    'bailey','passw0rd','shadow','123123','654321','superman','michael','football',
    'admin','welcome','login','hello','charlie','donald','password2','qwerty123',
    'p@ssw0rd','pass','test','guest','111111','000000','1q2w3e4r','zxcvbnm',
    'password123','admin123','root','toor','changeme','secret','default',
}

def _entropy(password):
    charset = 0
    if re.search(r'[a-z]', password): charset += 26
    if re.search(r'[A-Z]', password): charset += 26
    if re.search(r'\d', password): charset += 10
    if re.search(r'[^a-zA-Z0-9]', password): charset += 32
    return len(password) * math.log2(max(charset, 1))

def _strength(password):
    score = 0
    issues = []
    if len(password) >= 12: score += 2
    elif len(password) >= 8: score += 1
    else: issues.append("Too short (< 8 chars)")
    if re.search(r'[A-Z]', password): score += 1
    else: issues.append("No uppercase letters")
    if re.search(r'[a-z]', password): score += 1
    else: issues.append("No lowercase letters")
    if re.search(r'\d', password): score += 1
    else: issues.append("No digits")
    if re.search(r'[^a-zA-Z0-9]', password): score += 2
    else: issues.append("No special characters")
    if password.lower() in COMMON_PASSWORDS:
        score = 0
        issues.append("Commonly used password")
    if re.search(r'(.)\1{2,}', password): issues.append("Repeated character sequence")
    if re.search(r'(012|123|234|345|456|567|678|789|890|abc|bcd|cde|def)', password.lower()): issues.append("Sequential pattern detected")
    ent = _entropy(password)
    if score >= 6 and ent >= 50: level = "STRONG"
    elif score >= 4 and ent >= 30: level = "MEDIUM"
    elif score >= 2: level = "WEAK"
    else: level = "CRITICAL"
    return level, score, issues, round(ent, 1)

def analyze_passwords(passwords):
    results = []
    hashes = Counter()
    for pw in passwords:
        import hashlib
        h = hashlib.md5(pw.encode()).hexdigest()
        hashes[h] += 1

    for pw in passwords:
        import hashlib
        h = hashlib.md5(pw.encode()).hexdigest()
        level, score, issues, entropy = _strength(pw)
        reused = hashes[h] > 1
        if reused: issues.insert(0, f"Password reused {hashes[h]} times")
        masked = pw[0] + '*' * max(0, len(pw)-2) + pw[-1] if len(pw) > 2 else '***'
        results.append({
            "masked": masked,
            "length": len(pw),
            "strength": level,
            "score": score,
            "entropy": entropy,
            "reused": reused,
            "issues": issues,
        })

    total = len(results)
    strong = sum(1 for r in results if r['strength'] == 'STRONG')
    medium = sum(1 for r in results if r['strength'] == 'MEDIUM')
    weak = sum(1 for r in results if r['strength'] == 'WEAK')
    critical = sum(1 for r in results if r['strength'] == 'CRITICAL')
    reused_count = sum(1 for r in results if r['reused'])

    risk = "CRITICAL" if critical > 0 or reused_count > 0 else ("HIGH" if weak > total*0.5 else ("MEDIUM" if medium > total*0.5 else "LOW"))
    return {
        "total": total, "strong": strong, "medium": medium, "weak": weak,
        "critical": critical, "reused": reused_count, "overall_risk": risk,
        "results": results,
    }
