
import os, math
from collections import Counter

def _calc_entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy

def _lsb_analysis(pixels_flat):
    lsb_values = [p & 1 for p in pixels_flat]
    if not lsb_values:
        return 0.5, 0
    ones = sum(lsb_values)
    ratio = ones / len(lsb_values)
    n = len(lsb_values)
    expected = n / 2
    zeros = n - ones
    chi2 = ((ones - expected) ** 2 + (zeros - expected) ** 2) / expected
    return ratio, chi2

def detect_steganography(filepath):
    findings = []
    risk_score = 0
    ext = os.path.splitext(filepath)[1].lower()
    supported = {'.png', '.jpg', '.jpeg', '.bmp', '.gif', '.tiff', '.webp'}

    if ext not in supported:
        return {
            "verdict": "UNSUPPORTED",
            "message": f"File type '{ext}' not supported. Use PNG, JPG, BMP, GIF, TIFF, or WEBP.",
            "risk_score": 0, "findings": [],
        }

    try:
        from PIL import Image
        img = Image.open(filepath)
        img_rgb = img.convert('RGB')
        width, height = img.size
        pixels = list(img_rgb.getdata())
        r_channel = [p[0] for p in pixels]
        g_channel = [p[1] for p in pixels]
        b_channel = [p[2] for p in pixels]
        all_values = r_channel + g_channel + b_channel

        entropy = _calc_entropy(bytes(all_values))
        findings.append({"test": "Pixel Entropy", "value": f"{entropy:.4f} / 8.0",
            "detail": "High entropy suggests randomness that could indicate embedded data.", "flag": entropy > 7.5})
        if entropy > 7.5: risk_score += 20

        lsb_ratio, chi2 = _lsb_analysis(all_values)
        lsb_flag = abs(lsb_ratio - 0.5) < 0.005
        findings.append({"test": "LSB Distribution", "value": f"{lsb_ratio:.4f} (chi2={chi2:.2f})",
            "detail": "LSB ratio very close to 0.5 may indicate LSB steganography.", "flag": lsb_flag})
        if lsb_flag: risk_score += 30

        er = _calc_entropy(bytes(r_channel))
        eg = _calc_entropy(bytes(g_channel))
        eb = _calc_entropy(bytes(b_channel))
        channel_diff = max(er, eg, eb) - min(er, eg, eb)
        channel_flag = channel_diff > 1.5
        findings.append({"test": "Channel Entropy Diff", "value": f"R={er:.3f} G={eg:.3f} B={eb:.3f} diff={channel_diff:.3f}",
            "detail": "Large entropy difference between channels may suggest selective channel embedding.", "flag": channel_flag})
        if channel_flag: risk_score += 20

        file_size = os.path.getsize(filepath)
        expected_raw = width * height * 3
        size_ratio = file_size / max(expected_raw, 1)
        size_flag = (ext == '.png' and size_ratio > 0.95) or (ext in ('.jpg','.jpeg') and size_ratio > 0.85)
        findings.append({"test": "File Size Anomaly", "value": f"{file_size} bytes (ratio={size_ratio:.3f})",
            "detail": "File size significantly larger than expected for image dimensions.", "flag": size_flag})
        if size_flag: risk_score += 15

        trailing_flag = False
        trailing_bytes = 0
        with open(filepath, 'rb') as f:
            raw = f.read()
        if ext in ('.jpg', '.jpeg'):
            end_marker = raw.rfind(b'\xff\xd9')
            if end_marker != -1 and end_marker < len(raw) - 2:
                trailing_bytes = len(raw) - end_marker - 2
                trailing_flag = trailing_bytes > 64
        elif ext == '.png':
            end_marker = raw.rfind(b'IEND\xaeB`\x82')
            if end_marker != -1:
                end_pos = end_marker + 8
                if end_pos < len(raw):
                    trailing_bytes = len(raw) - end_pos
                    trailing_flag = trailing_bytes > 16
        findings.append({"test": "Trailing Data Check", "value": f"{trailing_bytes} bytes after image end",
            "detail": "Data found after image EOF marker is a strong indicator of hidden content.", "flag": trailing_flag})
        if trailing_flag: risk_score += 40

        risk_score = min(100, risk_score)
        flag_count = sum(1 for f in findings if f['flag'])
        if risk_score >= 60: verdict = "LIKELY STEGO"
        elif risk_score >= 30: verdict = "SUSPICIOUS"
        elif risk_score > 0: verdict = "LOW RISK"
        else: verdict = "CLEAN"

        msgs = {
            "LIKELY STEGO": f"High probability of hidden data detected ({flag_count} tests flagged).",
            "SUSPICIOUS": f"{flag_count} anomalies found. Patterns consistent with steganographic embedding.",
            "LOW RISK": "Minor anomalies detected. Likely benign.", "CLEAN": "No steganographic indicators found."
        }
        return {"verdict": verdict, "risk_score": risk_score, "flag_count": flag_count,
                "image_size": f"{width}x{height}", "file_size": file_size, "findings": findings,
                "message": msgs.get(verdict, "")}

    except ImportError:
        file_size = os.path.getsize(filepath)
        with open(filepath, 'rb') as f:
            data = f.read()
        entropy = _calc_entropy(data[:8192])
        findings = [{"test": "File Entropy", "value": f"{entropy:.4f}", "detail": "Basic entropy scan (Pillow not installed).", "flag": entropy > 7.6}]
        rs = 25 if entropy > 7.6 else 0
        return {"verdict": "SUSPICIOUS" if rs > 0 else "UNKNOWN", "risk_score": rs, "flag_count": sum(1 for f in findings if f['flag']),
                "file_size": file_size, "findings": findings, "message": "Basic analysis only. Install Pillow for full detection."}
    except Exception as e:
        return {"verdict": "ERROR", "message": str(e), "risk_score": 0, "findings": []}
