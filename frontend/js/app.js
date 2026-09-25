/**
 * CyberShield Frontend Application
 * Handles API calls, tab switching, demo loading, gauge animation, and scan history.
 */

const API_BASE = window.location.origin.includes('8000') 
  ? window.location.origin 
  : 'http://127.0.0.1:8000';

let scanHistory = [];

// Initialize application
document.addEventListener('DOMContentLoaded', () => {
  initTabs();
  loadHistoryFromStorage();
  checkApiHealth();
  // Poll API health every 15s
  setInterval(checkApiHealth, 15000);
});

// Check backend connectivity
async function checkApiHealth() {
  const dot = document.getElementById('statusDot');
  const text = document.getElementById('statusText');
  try {
    const res = await fetch(`${API_BASE}/api/v1/health`, { method: 'GET', signal: AbortSignal.timeout(3000) });
    if (res.ok) {
      dot.className = 'status-dot online';
      text.textContent = 'API Online';
    } else {
      throw new Error();
    }
  } catch (e) {
    dot.className = 'status-dot offline';
    text.textContent = 'Backend Offline';
  }
}

// Tab navigation
function initTabs() {
  const tabBtns = document.querySelectorAll('.tab-btn');
  tabBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      const targetId = btn.dataset.tab;
      tabBtns.forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.tab-content').forEach(c => c.style.display = 'none');

      btn.classList.add('active');
      const targetContent = document.getElementById(targetId);
      if (targetContent) targetContent.style.display = 'block';

      if (targetId === 'history-tab') {
        renderHistoryTable();
      }
    });
  });
}

// API Fetch Helper
async function postJSON(endpoint, payload) {
  const submitBtn = document.querySelector('.tab-content:not([style*="display: none"]) .btn-primary');
  const originalText = submitBtn ? submitBtn.innerHTML : '';
  if (submitBtn) {
    submitBtn.disabled = true;
    submitBtn.innerHTML = 'Scanning Threat Vectors...';
  }

  try {
    const res = await fetch(`${API_BASE}${endpoint}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `Server returned ${res.status}`);
    }
    const data = await res.json();
    updateResultPanel(data);
    addToHistory(data);
    return data;
  } catch (error) {
    alert(`Scan failed: ${error.message}\nEnsure the FastAPI backend is running on ${API_BASE}.`);
    throw error;
  } finally {
    if (submitBtn) {
      submitBtn.disabled = false;
      submitBtn.innerHTML = originalText;
    }
  }
}

// Render Result Panel
function updateResultPanel(data) {
  const scoreNum = document.getElementById('gaugeText');
  const gaugeBar = document.getElementById('gaugeBar');
  const badgePill = document.getElementById('badgePill');
  const verdictTitle = document.getElementById('verdictTitle');
  const confidenceBar = document.getElementById('confidenceBar');
  const confidenceText = document.getElementById('confidenceText');
  const reasonsList = document.getElementById('reasonsList');
  const evidenceGrid = document.getElementById('evidenceGrid');
  const recBox = document.getElementById('recommendationsBox');
  const recList = document.getElementById('recommendationsList');

  // Gauge & Color
  const score = data.score || 0;
  scoreNum.textContent = score;

  // Circle radius is 38 -> circumference = 2 * PI * 38 = ~238.76
  const circumference = 238.76;
  const offset = circumference - (score / 100) * circumference;
  gaugeBar.style.strokeDashoffset = offset;

  let color = '#10b981';
  let pillClass = 'safe';
  if (score >= 65) {
    color = '#ef4444';
    pillClass = 'danger';
  } else if (score >= 30) {
    color = '#f59e0b';
    pillClass = 'suspicious';
  }

  gaugeBar.style.stroke = color;
  badgePill.className = `badge-pill ${pillClass}`;
  badgePill.textContent = `${data.risk_level || 'EVALUATED'} RISK • ${data.label || 'VERDICT'}`;
  verdictTitle.textContent = `${data.scanner.toUpperCase()} ANALYSIS COMPLETE`;

  // Confidence
  const confPercent = Math.round((data.confidence || 0.75) * 100);
  confidenceBar.style.width = `${confPercent}%`;
  confidenceText.textContent = `Confidence: ${confPercent}%`;

  // Reasons
  reasonsList.innerHTML = (data.reasons && data.reasons.length > 0)
    ? data.reasons.map(r => `<li>${r}</li>`).join('')
    : '<li>No explicit threat indicators detected.</li>';

  // Evidence
  evidenceGrid.innerHTML = '';
  if (data.evidence && Object.keys(data.evidence).length > 0) {
    Object.entries(data.evidence).forEach(([key, val]) => {
      const tag = document.createElement('div');
      const valStr = typeof val === 'object' ? JSON.stringify(val) : String(val);
      const isRed = valStr.includes('false') || valStr.includes('true') && key.includes('payment') || valStr.includes('UNVERIFIED') || key.includes('spoofing');
      const isGreen = valStr.includes('VERIFIED') || key.includes('https');

      tag.className = `evidence-tag ${isRed ? 'flag' : isGreen ? 'ok' : ''}`;
      tag.textContent = `${key}: ${valStr}`;
      evidenceGrid.appendChild(tag);
    });
  } else {
    evidenceGrid.innerHTML = '<span class="text-muted" style="font-size:0.8rem;">No artifacts extracted.</span>';
  }

  // Recommendations
  if (data.recommendations && data.recommendations.length > 0) {
    recBox.style.display = 'block';
    recList.innerHTML = data.recommendations.map(r => `<li>${r}</li>`).join('');
  } else {
    recBox.style.display = 'none';
  }
}

// Scanner Actions
async function scanUrl() {
  const url = document.getElementById('urlInput').value.trim();
  if (!url) return alert('Please enter a URL to scan.');
  await postJSON('/api/v1/scan/url', { url });
}

async function scanEmail() {
  const email_text = document.getElementById('emailInput').value.trim();
  const sender = document.getElementById('senderInput').value.trim();
  const subject = document.getElementById('subjectInput').value.trim();
  if (!email_text && !sender) return alert('Please provide email text or sender address.');
  await postJSON('/api/v1/scan/email', { email_text, sender: sender || null, subject: subject || null });
}

async function scanNews() {
  const text = document.getElementById('newsInput').value.trim();
  const source_url = document.getElementById('newsSourceInput').value.trim();
  if (!text) return alert('Please paste news headline or article body.');
  await postJSON('/api/v1/scan/news', { text, source_url: source_url || null });
}

async function scanInternship() {
  const company_name = document.getElementById('companyName').value.trim();
  if (!company_name) return alert('Company name is required for verification.');

  const payload = {
    company_name,
    title: document.getElementById('jobTitle').value.trim() || 'Intern',
    website: document.getElementById('companyWebsite').value.trim() || null,
    recruiter_email: document.getElementById('recruiterEmail').value.trim() || null,
    stipend: document.getElementById('stipend').value.trim() || null,
    location: document.getElementById('location').value.trim() || null,
    source_url: document.getElementById('sourceUrl').value.trim() || null,
    description: document.getElementById('jobDescription').value.trim(),
    asks_for_payment: document.getElementById('asksForPayment').checked
  };

  await postJSON('/api/v1/scan/internship', payload);
}

// Demo Sample Loaders
function loadUrlDemo(type) {
  const input = document.getElementById('urlInput');
  if (type === 'scam') {
    input.value = 'http://secure-login-update-paypal.xyz/auth/verify?id=92847';
  } else {
    input.value = 'https://github.com/torvalds/linux';
  }
}

function loadEmailDemo(type) {
  const sender = document.getElementById('senderInput');
  const subject = document.getElementById('subjectInput');
  const body = document.getElementById('emailInput');

  if (type === 'scam') {
    sender.value = 'support@paypal-security-alert.tk';
    subject.value = 'URGENT: Your account has been suspended';
    body.value = 'Dear Customer, unauthorized login attempts were detected on your account. Your access will be terminated within 24 hours. Click the link below to verify your password and update your billing credentials: http://bit.ly/secure-verify-98';
  } else {
    sender.value = 'alice.chen@enterprise.org';
    subject.value = 'Quarterly Sprint Planning & Architecture Review';
    body.value = 'Hi team, please review the sprint roadmap before our sync on Thursday afternoon. The design doc is available on our internal wiki.';
  }
}

function loadNewsDemo(type) {
  const body = document.getElementById('newsInput');
  const source = document.getElementById('newsSourceInput');

  if (type === 'scam') {
    source.value = 'https://real-secret-health-truth.xyz/article?id=837';
    body.value = 'SHOCKING TRUTH: The 100% secret miracle cure that doctors and big pharma hate and government is hiding! SHARE BEFORE DELETED by corrupt media right now to all your family and friends!!!';
  } else {
    source.value = 'https://www.reuters.com/business/finance';
    body.value = 'Global technology firms reported quarterly earnings matching analyst expectations today as supply chain constraints eased, according to financial disclosures cited by Reuters.';
  }
}

function loadInternshipDemo(type) {
  const company = document.getElementById('companyName');
  const title = document.getElementById('jobTitle');
  const website = document.getElementById('companyWebsite');
  const email = document.getElementById('recruiterEmail');
  const stipend = document.getElementById('stipend');
  const location = document.getElementById('location');
  const source = document.getElementById('sourceUrl');
  const desc = document.getElementById('jobDescription');
  const payment = document.getElementById('asksForPayment');

  if (type === 'scam') {
    company.value = 'Instant Global Tech Services';
    title.value = 'Remote Data Entry & Form Filling Intern';
    website.value = 'http://bit.ly/quick-tech-jobs';
    email.value = 'instantglobal.recruiter2026@gmail.com';
    stipend.value = '₹45,000 / week';
    location.value = 'Remote (Work From Home)';
    source.value = 'http://bit.ly/apply-fast-telegram';
    desc.value = 'Urgent hiring! Direct selection with no interview required. Guaranteed job placement. You must pay a refundable registration fee of ₹1,500 for your laptop gate pass and ID card. Contact HR immediately on Telegram: @globaltech_hr.';
    payment.checked = true;
  } else {
    company.value = 'Tata Consultancy Services Limited';
    title.value = 'Graduate Engineering Trainee';
    website.value = 'https://www.tcs.com/careers';
    email.value = 'campus.recruitment@tcs.com';
    stipend.value = '₹25,000 / month';
    location.value = 'Bengaluru / Hyderabad (Hybrid)';
    source.value = 'https://ibegin.tcs.com';
    desc.value = '6 months structured graduate engineering program covering cloud computing, testing, and full-stack development. Evaluation based on technical coding assessment followed by technical and HR interview rounds.';
    payment.checked = false;
  }
}

// History Management
function addToHistory(data) {
  const entry = {
    id: Date.now(),
    scanner: data.scanner,
    label: data.label,
    score: data.score,
    risk_level: data.risk_level,
    reasonsCount: (data.reasons || []).length,
    timestamp: new Date().toLocaleTimeString(),
    fullData: data
  };
  scanHistory.unshift(entry);
  if (scanHistory.length > 30) scanHistory.pop();
  try {
    localStorage.setItem('cybershield_history', JSON.stringify(scanHistory));
  } catch (e) {}
}

function loadHistoryFromStorage() {
  try {
    const raw = localStorage.getItem('cybershield_history');
    if (raw) scanHistory = JSON.parse(raw);
  } catch (e) {
    scanHistory = [];
  }
}

function renderHistoryTable() {
  const tbody = document.getElementById('historyTableBody');
  if (!tbody) return;
  tbody.innerHTML = '';

  if (scanHistory.length === 0) {
    tbody.innerHTML = '<tr><td colspan="5" class="text-muted" style="text-align:center; padding:24px;">No scans recorded in this session.</td></tr>';
    return;
  }

  scanHistory.forEach(item => {
    const tr = document.createElement('tr');
    const color = item.score >= 65 ? '#ef4444' : item.score >= 30 ? '#f59e0b' : '#10b981';
    tr.innerHTML = `
      <td><strong>${item.scanner.toUpperCase()}</strong></td>
      <td><span style="color:${color}; font-weight:700;">${item.score}/100</span></td>
      <td><span class="badge-pill ${item.score >= 65 ? 'danger' : item.score >= 30 ? 'suspicious' : 'safe'}" style="font-size:0.7rem;">${item.label}</span></td>
      <td>${item.timestamp}</td>
      <td><button class="btn-secondary" style="padding:4px 10px; font-size:0.75rem;" onclick="reinspectHistory(${item.id})">Inspect</button></td>
    `;
    tbody.appendChild(tr);
  });
}

function reinspectHistory(id) {
  const item = scanHistory.find(x => x.id === id);
  if (item && item.fullData) {
    updateResultPanel(item.fullData);
  }
}

function clearHistory() {
  scanHistory = [];
  localStorage.removeItem('cybershield_history');
  renderHistoryTable();
}
