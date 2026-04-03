from flask import Flask, render_template, request, jsonify
import os, json
from modules.log_intrusion_ai import analyze_log
from modules.file_integrity import check_integrity, save_baseline
from modules.file_anomaly import scan_file_anomaly
from modules.stego_detector import detect_steganography
from modules.password_analyzer import analyze_passwords
from modules.log_integrity import verify_log_integrity

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024

os.makedirs('uploads', exist_ok=True)
os.makedirs('reports', exist_ok=True)

REPORTS_FILE = 'reports/all_reports.json'

def save_report(module, result):
    reports = []
    if os.path.exists(REPORTS_FILE):
        with open(REPORTS_FILE) as f:
            try: reports = json.load(f)
            except: reports = []
    from datetime import datetime
    reports.append({
        'module': module,
        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'result': result
    })
    reports = reports[-100:]
    with open(REPORTS_FILE, 'w') as f:
        json.dump(reports, f, indent=2)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/log-intrusion', methods=['GET', 'POST'])
def log_intrusion():
    result = None
    if request.method == 'POST':
        file = request.files.get('logfile')
        if file:
            path = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
            file.save(path)
            result = analyze_log(path)
            save_report('Log Intrusion AI', result)
    return render_template('log_intrusion.html', result=result)

@app.route('/file-integrity', methods=['GET', 'POST'])
def file_integrity():
    result = None
    if request.method == 'POST':
        action = request.form.get('action')
        file = request.files.get('targetfile')
        if file:
            path = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
            file.save(path)
            if action == 'baseline':
                result = save_baseline(path)
            elif action == 'check':
                result = check_integrity(path)
                save_report('File Integrity Monitor', result)
    return render_template('file_integrity.html', result=result)

@app.route('/file-anomaly', methods=['GET', 'POST'])
def file_anomaly():
    result = None
    if request.method == 'POST':
        file = request.files.get('scanfile')
        if file:
            path = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
            file.save(path)
            result = scan_file_anomaly(path, file.filename)
            save_report('File Anomaly Scanner', result)
    return render_template('file_anomaly.html', result=result)

@app.route('/stego-detection', methods=['GET', 'POST'])
def stego_detection():
    result = None
    if request.method == 'POST':
        file = request.files.get('imagefile')
        if file:
            path = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
            file.save(path)
            result = detect_steganography(path)
            save_report('Steganography Detector', result)
    return render_template('stego_detection.html', result=result)

@app.route('/password-analyzer', methods=['GET', 'POST'])
def password_analyzer():
    result = None
    if request.method == 'POST':
        passwords_text = request.form.get('passwords', '')
        passwords = [p.strip() for p in passwords_text.strip().splitlines() if p.strip()]
        if passwords:
            result = analyze_passwords(passwords)
            save_report('Password Risk Analyzer', result)
    return render_template('password_analyzer.html', result=result)

@app.route('/log-integrity', methods=['GET', 'POST'])
def log_integrity():
    result = None
    if request.method == 'POST':
        action = request.form.get('action')
        file = request.files.get('logfile')
        if file:
            path = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
            file.save(path)
            result = verify_log_integrity(path, action)
            save_report('Log Integrity Verifier', result)
    return render_template('log_integrity.html', result=result)

@app.route('/reports')
def reports():
    all_reports = []
    if os.path.exists(REPORTS_FILE):
        with open(REPORTS_FILE) as f:
            try: all_reports = json.load(f)
            except: all_reports = []
    all_reports.reverse()
    return render_template('reports.html', reports=all_reports)

@app.route('/api/stats')
def api_stats():
    all_reports = []
    if os.path.exists(REPORTS_FILE):
        with open(REPORTS_FILE) as f:
            try: all_reports = json.load(f)
            except: all_reports = []
    counts = {}
    for r in all_reports:
        m = r['module']
        counts[m] = counts.get(m, 0) + 1
    return jsonify({'total': len(all_reports), 'by_module': counts})

if __name__ == '__main__':
    app.run(debug=True, port=6969)
