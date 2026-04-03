// ── Clock ──────────────────────────────────────────────────────
function updateClock() {
  const el = document.getElementById('systemTime');
  if (!el) return;
  const now = new Date();
  el.textContent = now.toISOString().replace('T', ' ').substring(0, 19) + ' UTC';
}
updateClock();
setInterval(updateClock, 1000);

// ── Upload Zone drag-and-drop ──────────────────────────────────
document.querySelectorAll('.upload-zone').forEach(zone => {
  const input = zone.querySelector('input[type="file"]');

  zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('dragover'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('dragover'));
  zone.addEventListener('drop', e => {
    e.preventDefault(); zone.classList.remove('dragover');
    if (e.dataTransfer.files[0]) {
      input.files = e.dataTransfer.files;
      input.dispatchEvent(new Event('change'));
    }
  });

  if (input) {
    input.addEventListener('change', () => {
      const fn = zone.querySelector('.upload-filename');
      if (fn && input.files[0]) {
        fn.textContent = '📎 ' + input.files[0].name;
      }
    });
  }
});

// ── Loading overlay helpers ────────────────────────────────────
function showLoading(msg = 'ANALYZING...') {
  const overlay = document.getElementById('loadingOverlay');
  if (overlay) {
    overlay.querySelector('.loading-text').textContent = msg;
    overlay.classList.add('active');
  }
}
function hideLoading() {
  const overlay = document.getElementById('loadingOverlay');
  if (overlay) overlay.classList.remove('active');
}

// ── Risk bar color ────────────────────────────────────────────
function riskColor(score) {
  if (score >= 70) return '#ff3366';
  if (score >= 40) return '#ff7700';
  if (score >= 20) return '#ffcc00';
  return '#00ff88';
}

// ── Severity badge HTML ────────────────────────────────────────
function severityBadge(sev) {
  const map = {
    'CRITICAL': 'badge-critical',
    'HIGH':     'badge-high',
    'MEDIUM':   'badge-medium',
    'LOW':      'badge-low',
    'CLEAN':    'badge-clean',
  };
  return `<span class="badge ${map[sev] || 'badge-low'}">${sev}</span>`;
}

// ── Strength color ─────────────────────────────────────────────
function strengthColor(s) {
  const map = {
    'STRONG': '#00ff88', 'MODERATE': '#ffcc00',
    'WEAK': '#ff7700', 'VERY_WEAK': '#ff3366',
  };
  return map[s] || '#6a8fa8';
}

// ── Animated counter ──────────────────────────────────────────
function animateCounter(el, target, duration = 800) {
  const start = performance.now();
  function step(now) {
    const progress = Math.min((now - start) / duration, 1);
    const ease = 1 - Math.pow(1 - progress, 3);
    el.textContent = Math.round(ease * target);
    if (progress < 1) requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}

// ── Generic API call with file ────────────────────────────────
async function submitFile(endpoint, fileInput, onSuccess, onError) {
  if (!fileInput.files || !fileInput.files[0]) {
    alert('Please select a file first.');
    return;
  }
  const formData = new FormData();
  formData.append('file', fileInput.files[0]);
  showLoading();
  try {
    const res = await fetch(endpoint, { method: 'POST', body: formData });
    const data = await res.json();
    hideLoading();
    if (data.error) { onError(data.error); } else { onSuccess(data); }
  } catch (err) {
    hideLoading();
    onError('Network error: ' + err.message);
  }
}
