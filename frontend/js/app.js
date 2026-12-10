/**
 * CyberShield AI v2.0 Frontend Application
 * Autonomous AI Investigation, Batch Triage, Security Copilot, Scanners, and Analytics.
 */

const isStaticDevPort = ['5500', '5501', '3000', '5173', '8080'].includes(window.location.port);
const API_BASE = (window.location.protocol.startsWith('http') && !isStaticDevPort)
  ? window.location.origin
  : 'http://127.0.0.1:8000';

let scanHistory = [];
let activeResultData = null;
let lastBatchData = null;
let copilotHistory = [];

// Initialize application
document.addEventListener('DOMContentLoaded', () => {
  initTabs();
  loadHistoryFromStorage();
  loadAiSettingsToUi();
  checkApiHealth();
  checkAiStatus();
  setInterval(checkApiHealth, 15000);
});

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Check backend connectivity
async function checkApiHealth() {
  const dot = document.getElementById('statusDot');
  const text = document.getElementById('statusText');
  try {
    const res = await fetch(`${API_BASE}/api/v1/health`, { method: 'GET', signal: AbortSignal.timeout(4000) });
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

async function checkAiStatus() {
  const aiText = document.getElementById('aiModeText');
  const localCfg = getAiConfigOverride();
  if (localCfg && localCfg.api_key) {
    aiText.textContent = `Hybrid LLM (${localCfg.provider === 'auto' ? 'Custom Key' : localCfg.provider.toUpperCase()})`;
    return;
  }
  if (localCfg && localCfg.provider === 'local') {
    aiText.textContent = 'Local Autonomous AI';
    return;
  }
  try {
    const res = await fetch(`${API_BASE}/api/v1/ai/status`, { signal: AbortSignal.timeout(3000) });
    if (res.ok) {
      const data = await res.json();
      aiText.textContent = data.llm_configured
        ? `Hybrid LLM (${String(data.active_provider).toUpperCase()})`
        : 'Local Autonomous AI';
    }
  } catch (e) {
    aiText.textContent = 'Local Autonomous AI';
  }
}

// Session AI Settings (stored in browser sessionStorage only)
function getAiConfigOverride() {
  try {
    const raw = sessionStorage.getItem('cybershield_ai_cfg');
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed.provider && !parsed.api_key && !parsed.model) return null;
    return parsed;
  } catch (e) {
    return null;
  }
}

function loadAiSettingsToUi() {
  const cfg = getAiConfigOverride();
  if (!cfg) return;
  document.getElementById('aiProviderSelect').value = cfg.provider || 'auto';
  document.getElementById('aiApiKeyInput').value = cfg.api_key || '';
  document.getElementById('aiModelInput').value = cfg.model || '';
}

function openAiModal() {
  loadAiSettingsToUi();
  document.getElementById('aiSettingsModal').classList.add('open');
}

function closeAiModal() {
  document.getElementById('aiSettingsModal').classList.remove('open');
}

function saveAiSettings() {
  const provider = document.getElementById('aiProviderSelect').value;
  const api_key = document.getElementById('aiApiKeyInput').value.trim() || null;
  const model = document.getElementById('aiModelInput').value.trim() || null;
  sessionStorage.setItem('cybershield_ai_cfg', JSON.stringify({ provider, api_key, model }));
  closeAiModal();
  checkAiStatus();
}

function clearAiSettings() {
  sessionStorage.removeItem('cybershield_ai_cfg');
  document.getElementById('aiProviderSelect').value = 'auto';
  document.getElementById('aiApiKeyInput').value = '';
  document.getElementById('aiModelInput').value = '';
  closeAiModal();
  checkAiStatus();
}

// Tab navigation
function switchToTab(targetId) {
  const tabBtns = document.querySelectorAll('.tab-btn');
  tabBtns.forEach(b => b.classList.toggle('active', b.dataset.tab === targetId));
  document.querySelectorAll('.tab-content').forEach(c => {
    c.style.display = c.id === targetId ? 'block' : 'none';
  });
  if (targetId === 'history-tab') {
    refreshHistoryAndAnalytics();
  }
}

function initTabs() {
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => switchToTab(btn.dataset.tab));
  });
}

// Generic API Fetch Helper
async function postJSON(endpoint, payload, { updatePanel = true, addHistory = true, btnSelector = null } = {}) {
  const submitBtn = btnSelector
    ? document.querySelector(btnSelector)
    : document.querySelector('.tab-content:not([style*="display: none"]) .btn-primary');
  const originalText = submitBtn ? submitBtn.innerHTML : '';
  if (submitBtn) {
    submitBtn.disabled = true;
    submitBtn.innerHTML = 'Running AI Analysis...';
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
    if (updatePanel) {
      updateResultPanel(data);
    }
    if (addHistory) {
      addToHistory(data);
    }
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

// Render Unified Result Panel (supports both classic scanners & AI Investigations)
function updateResultPanel(data) {
  activeResultData = data;
  const scoreNum = document.getElementById('gaugeText');
  const gaugeBar = document.getElementById('gaugeBar');
  const badgePill = document.getElementById('badgePill');
  const verdictTitle = document.getElementById('verdictTitle');
  const confidenceBar = document.getElementById('confidenceBar');
  const confidenceText = document.getElementById('confidenceText');
  const summaryBox = document.getElementById('aiSummaryBox');
  const tacticsSection = document.getElementById('tacticsSection');
  const tacticsWrap = document.getElementById('tacticsWrap');
  const reasonsList = document.getElementById('reasonsList');
  const evidenceGrid = document.getElementById('evidenceGrid');
  const recBox = document.getElementById('recommendationsBox');
  const recList = document.getElementById('recommendationsList');
  const panelActions = document.getElementById('panelActions');

  const score = data.score || 0;
  scoreNum.textContent = score;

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
  const priorityTag = data.triage_priority ? `${data.triage_priority} • ` : '';
  badgePill.textContent = `${priorityTag}${data.risk_level || 'EVALUATED'} RISK • ${data.label || 'VERDICT'}`;

  const vectorName = (data.primary_vector || data.scanner || 'THREAT').toUpperCase();
  verdictTitle.textContent = `${vectorName} ANALYSIS COMPLETE`;

  const confPercent = Math.round((data.confidence || 0.75) * 100);
  confidenceBar.style.width = `${confPercent}%`;
  const aiBadge = data.ai_mode ? ` • ${data.ai_mode}` : '';
  confidenceText.textContent = `Confidence: ${confPercent}%${aiBadge}`;

  // Executive AI Summary
  if (data.executive_summary) {
    summaryBox.style.display = 'block';
    summaryBox.innerHTML = `<strong>🤖 AI Threat Brief:</strong> ${escapeHtml(data.executive_summary)}`;
  } else {
    summaryBox.style.display = 'none';
  }

  // Threat Tactics
  if (data.tactics_detected && data.tactics_detected.length > 0) {
    tacticsSection.style.display = 'block';
    tacticsWrap.innerHTML = data.tactics_detected
      .map(t => `<span class="tactic-badge">${escapeHtml(t)}</span>`)
      .join('');
  } else {
    tacticsSection.style.display = 'none';
  }

  // Reasons
  reasonsList.innerHTML = (data.reasons && data.reasons.length > 0)
    ? data.reasons.map(r => `<li>${escapeHtml(r)}</li>`).join('')
    : '<li>No explicit threat indicators detected.</li>';

  // Evidence / IOCs
  evidenceGrid.innerHTML = '';
  const tags = [];
  if (data.iocs) {
    (data.iocs.urls || []).forEach(u => tags.push({ key: 'ioc_url', val: u, flag: score >= 30 }));
    (data.iocs.emails || []).forEach(e => tags.push({ key: 'ioc_email', val: e, flag: score >= 30 }));
    (data.iocs.messaging_handles || []).forEach(h => tags.push({ key: 'ioc_handle', val: h, flag: true }));
    (data.iocs.payment_mentions || []).forEach(p => tags.push({ key: 'payment_cue', val: p, flag: true }));
    (data.iocs.detected_brands || []).forEach(b => tags.push({ key: 'brand', val: b, flag: false }));
    (data.iocs.cin_numbers || []).forEach(c => tags.push({ key: 'cin', val: c, ok: true }));
  }
  if (data.evidence && Object.keys(data.evidence).length > 0) {
    Object.entries(data.evidence).forEach(([key, val]) => {
      const valStr = typeof val === 'object' ? JSON.stringify(val) : String(val);
      const isRed = valStr.includes('false') || (valStr.includes('true') && key.includes('payment')) || valStr.includes('UNVERIFIED') || key.includes('spoofing');
      const isGreen = valStr.includes('VERIFIED') || key.includes('https');
      tags.push({ key, val: valStr, flag: isRed, ok: isGreen });
    });
  }

  if (tags.length > 0) {
    tags.slice(0, 14).forEach(t => {
      const tag = document.createElement('div');
      tag.className = `evidence-tag ${t.flag ? 'flag' : t.ok ? 'ok' : ''}`;
      tag.textContent = `${t.key}: ${t.val}`;
      evidenceGrid.appendChild(tag);
    });
  } else {
    evidenceGrid.innerHTML = '<span class="text-muted" style="font-size:0.8rem;">No artifacts extracted.</span>';
  }

  // Playbook / Recommendations
  const recs = data.playbook || data.recommendations || [];
  if (recs.length > 0) {
    recBox.style.display = 'block';
    recList.innerHTML = recs.map(r => `<li>${escapeHtml(r)}</li>`).join('');
  } else {
    recBox.style.display = 'none';
  }

  panelActions.style.display = 'flex';
}

// Render Autonomous Agent Trace
function renderAgentTrace(steps) {
  const section = document.getElementById('agentTraceSection');
  const list = document.getElementById('agentTraceList');
  if (!steps || steps.length === 0) {
    section.style.display = 'none';
    return;
  }
  section.style.display = 'block';
  list.innerHTML = steps.map(s => `
    <div class="trace-step">
      <div>
        <div class="trace-step-title">Step ${escapeHtml(s.step)}: ${escapeHtml(s.name)}</div>
        <div class="trace-step-detail">${escapeHtml(s.detail)}</div>
      </div>
      <span class="trace-step-time">${escapeHtml(s.duration_ms)} ms</span>
    </div>
  `).join('');
}

// 1. Autonomous AI Investigation
async function runAiInvestigation() {
  const raw_input = document.getElementById('aiRawInput').value.trim();
  if (!raw_input) return alert('Paste a URL, email, job offer, or message to investigate.');

  const hint = document.getElementById('aiVectorHint').value;
  const companyOrSender = document.getElementById('aiCompanyHint').value.trim();
  const metadata = {};
  if (companyOrSender) {
    if (companyOrSender.includes('@')) metadata.sender = companyOrSender;
    else metadata.company_name = companyOrSender;
  }

  const data = await postJSON('/api/v1/ai/investigate', {
    raw_input,
    hint,
    metadata: Object.keys(metadata).length ? metadata : null,
    ai_config: getAiConfigOverride(),
  });
  renderAgentTrace(data.agent_steps);
}

function loadAiDemo(type) {
  const input = document.getElementById('aiRawInput');
  const hint = document.getElementById('aiVectorHint');
  const comp = document.getElementById('aiCompanyHint');
  hint.value = 'auto';

  if (type === 'job_scam') {
    comp.value = 'Instant Global Tech Services';
    input.value = 'URGENT HIRING: Congratulations! You are selected for Remote Data Entry Intern at Instant Global Tech Services (₹45,000/week, no interview required). Pay refundable registration fee of ₹1,500 at http://bit.ly/quick-tech-jobs and contact HR on Telegram @globaltech_hr or instantglobal.recruiter2026@gmail.com.';
  } else if (type === 'phish_chain') {
    comp.value = '';
    input.value = 'From: support@paypal-security-alert.tk\nSubject: URGENT: Your account has been suspended\n\nDear Customer, unauthorized access was detected. Your account will be terminated within 24 hours unless you verify your password immediately at http://secure-login-update-paypal.xyz/auth?id=92847';
  } else {
    comp.value = 'Infosys Limited';
    input.value = 'Offer from Infosys Limited (https://www.infosys.com/careers) for Software Engineering Intern in Bengaluru. Recruiter: campus.hiring@infosys.com. Evaluation includes online coding assessment and technical interview. Stipend: ₹25,000/month.';
  }
}

// 2. Batch AI Triage
async function runBatchTextTriage() {
  const bulk_text = document.getElementById('batchTextInput').value.trim();
  if (!bulk_text) return alert('Enter one or more URLs or messages (one per line).');

  const data = await postJSON(
    '/api/v1/ai/batch',
    { bulk_text, ai_config: getAiConfigOverride() },
    { updatePanel: false, addHistory: false }
  );
  renderBatchResults(data);
}

async function runBatchFileUpload() {
  const fileInput = document.getElementById('batchFileInput');
  const file = fileInput.files && fileInput.files[0];
  if (!file) return alert('Please choose a .csv or .txt file first.');

  const formData = new FormData();
  formData.append('file', file);

  try {
    const res = await fetch(`${API_BASE}/api/v1/ai/batch/csv`, {
      method: 'POST',
      body: formData
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `Server returned ${res.status}`);
    }
    const data = await res.json();
    renderBatchResults(data);
  } catch (error) {
    alert(`Batch upload failed: ${error.message}`);
  }
}

function loadBatchDemo() {
  document.getElementById('batchTextInput').value = [
    'http://secure-login-update-paypal.xyz/auth',
    'Urgent hiring at Quick Tech! No interview, pay ₹1500 registration fee on Telegram @quickhr',
    'SHOCKING TRUTH: Secret miracle cure doctors hate! SHARE BEFORE DELETED!!!',
    'https://github.com/torvalds/linux',
    'Infosys Limited Software Intern via campus.hiring@infosys.com https://www.infosys.com/careers'
  ].join('\n');
}

function renderBatchResults(data) {
  lastBatchData = data;
  const wrap = document.getElementById('batchResultsWrap');
  const kpiGrid = document.getElementById('batchKpiGrid');
  const tbody = document.getElementById('batchTableBody');
  wrap.style.display = 'block';
  document.getElementById('exportBatchMdBtn').style.display = 'inline-flex';
  document.getElementById('exportBatchJsonBtn').style.display = 'inline-flex';

  const s = data.summary;
  kpiGrid.innerHTML = `
    <div class="kpi-card"><div class="kpi-value">${s.total}</div><div class="kpi-label">Scanned</div></div>
    <div class="kpi-card"><div class="kpi-value" style="color:#ef4444;">${s.critical_or_high}</div><div class="kpi-label">Critical / High</div></div>
    <div class="kpi-card"><div class="kpi-value" style="color:#f59e0b;">${s.moderate}</div><div class="kpi-label">Moderate</div></div>
    <div class="kpi-card"><div class="kpi-value" style="color:#10b981;">${s.safe}</div><div class="kpi-label">Safe</div></div>
  `;

  tbody.innerHTML = '';
  data.results.forEach((item, idx) => {
    const tr = document.createElement('tr');
    const color = item.score >= 65 ? '#ef4444' : item.score >= 30 ? '#f59e0b' : '#10b981';
    const badgeClass = item.score >= 65 ? 'danger' : item.score >= 30 ? 'suspicious' : 'safe';
    tr.innerHTML = `
      <td><span class="badge-pill ${badgeClass}" style="font-size:0.68rem;">${escapeHtml(item.triage_priority)}</span></td>
      <td><strong>${escapeHtml(item.primary_vector.toUpperCase())}</strong></td>
      <td><span style="color:${color}; font-weight:700;">${item.score}/100</span></td>
      <td style="max-width:240px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(item.preview)}</td>
      <td><button class="btn-secondary btn-xs" onclick="inspectBatchItem(${idx})">Inspect</button></td>
    `;
    tbody.appendChild(tr);
  });

  if (data.results.length > 0) {
    updateResultPanel(data.results[0].investigation);
  }
}

function inspectBatchItem(index) {
  if (lastBatchData && lastBatchData.results[index]) {
    updateResultPanel(lastBatchData.results[index].investigation);
  }
}

// 3. AI Security Copilot
function appendChatMessage(role, text) {
  const box = document.getElementById('copilotMessages');
  const div = document.createElement('div');
  div.className = `chat-msg ${role}`;
  div.textContent = text;
  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
}

function sendCopilotPreset(promptText) {
  document.getElementById('copilotInput').value = promptText;
  sendCopilotMessage();
}

function askCopilotAboutActive() {
  switchToTab('copilot-tab');
  sendCopilotPreset('Explain the active scan findings, risk tactics, and what I should do next.');
}

async function sendCopilotMessage() {
  const input = document.getElementById('copilotInput');
  const message = input.value.trim();
  if (!message) return;

  input.value = '';
  appendChatMessage('user', message);

  try {
    const res = await fetch(`${API_BASE}/api/v1/ai/copilot`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        message,
        context: activeResultData,
        history: copilotHistory.slice(-6),
        auto_investigate: true,
        ai_config: getAiConfigOverride(),
      })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `Server returned ${res.status}`);
    }
    const data = await res.json();
    appendChatMessage('assistant', data.reply);
    copilotHistory.push({ role: 'user', content: message });
    copilotHistory.push({ role: 'assistant', content: data.reply });

    if (data.auto_investigation) {
      updateResultPanel(data.auto_investigation);
      addToHistory(data.auto_investigation);
    }
  } catch (error) {
    appendChatMessage('assistant', `Error contacting CyberShield Copilot: ${error.message}`);
  }
}

// 4. Report Export
async function exportReport(format, isBatch) {
  const payload = {
    format,
    title: isBatch ? 'CyberShield Batch Threat Triage Report' : 'CyberShield Incident Intelligence Report',
    investigation: isBatch ? null : activeResultData,
    batch: isBatch ? lastBatchData : null,
  };
  if (!payload.investigation && !payload.batch) {
    return alert('Run an analysis or batch triage before exporting.');
  }

  try {
    const res = await fetch(`${API_BASE}/api/v1/ai/report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    if (!res.ok) throw new Error(`Server returned ${res.status}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = format === 'json' ? 'cybershield-report.json' : 'cybershield-report.md';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch (error) {
    alert(`Report export failed: ${error.message}`);
  }
}

// 5. Classic Specialized Scanners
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
  input.value = type === 'scam'
    ? 'http://secure-login-update-paypal.xyz/auth/verify?id=92847'
    : 'https://github.com/torvalds/linux';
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

// History & Analytics Management
function addToHistory(data) {
  const vectorName = data.primary_vector ? `ai:${data.primary_vector}` : (data.scanner || 'scan');
  const entry = {
    id: data.investigation_id || Date.now(),
    scanner: vectorName,
    label: data.label,
    score: data.score,
    risk_level: data.risk_level,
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

async function refreshHistoryAndAnalytics() {
  const analyticsGrid = document.getElementById('analyticsKpiGrid');
  try {
    const [histRes, statsRes] = await Promise.all([
      fetch(`${API_BASE}/api/v1/history?limit=30`, { signal: AbortSignal.timeout(3000) }),
      fetch(`${API_BASE}/api/v1/analytics`, { signal: AbortSignal.timeout(3000) })
    ]);
    if (statsRes.ok) {
      const s = await statsRes.json();
      analyticsGrid.innerHTML = `
        <div class="kpi-card"><div class="kpi-value">${s.total_scans}</div><div class="kpi-label">Total Scans</div></div>
        <div class="kpi-card"><div class="kpi-value" style="color:#ef4444;">${s.dangerous_count}</div><div class="kpi-label">Dangerous</div></div>
        <div class="kpi-card"><div class="kpi-value" style="color:#f59e0b;">${s.suspicious_count}</div><div class="kpi-label">Suspicious</div></div>
        <div class="kpi-card"><div class="kpi-value" style="color:#10b981;">${s.safe_count}</div><div class="kpi-label">Safe</div></div>
      `;
    }
    if (histRes.ok) {
      const h = await histRes.json();
      if (Array.isArray(h.items) && h.items.length > 0) {
        scanHistory = h.items.map(item => ({
          id: item.id,
          scanner: item.scanner,
          label: item.label,
          score: item.score,
          risk_level: item.risk_level,
          timestamp: new Date(item.created_at).toLocaleTimeString(),
          fullData: item.payload
        }));
      }
    }
  } catch (e) {
    analyticsGrid.innerHTML = '';
  }
  renderHistoryTable();
}

function renderHistoryTable() {
  const tbody = document.getElementById('historyTableBody');
  if (!tbody) return;
  tbody.innerHTML = '';

  if (scanHistory.length === 0) {
    tbody.innerHTML = '<tr><td colspan="5" class="text-muted" style="text-align:center; padding:24px;">No scans recorded yet.</td></tr>';
    return;
  }

  scanHistory.forEach((item, idx) => {
    const tr = document.createElement('tr');
    const color = item.score >= 65 ? '#ef4444' : item.score >= 30 ? '#f59e0b' : '#10b981';
    const badgeClass = item.score >= 65 ? 'danger' : item.score >= 30 ? 'suspicious' : 'safe';
    tr.innerHTML = `
      <td><strong>${escapeHtml(String(item.scanner).toUpperCase())}</strong></td>
      <td><span style="color:${color}; font-weight:700;">${item.score}/100</span></td>
      <td><span class="badge-pill ${badgeClass}" style="font-size:0.7rem;">${escapeHtml(item.label)}</span></td>
      <td>${escapeHtml(item.timestamp)}</td>
      <td><button class="btn-secondary btn-xs" onclick="reinspectHistory(${idx})">Inspect</button></td>
    `;
    tbody.appendChild(tr);
  });
}

function reinspectHistory(idx) {
  const item = scanHistory[idx];
  if (item && item.fullData) {
    updateResultPanel(item.fullData);
  }
}

async function clearHistory() {
  scanHistory = [];
  localStorage.removeItem('cybershield_history');
  try {
    await fetch(`${API_BASE}/api/v1/history`, { method: 'DELETE' });
  } catch (e) {}
  refreshHistoryAndAnalytics();
}
