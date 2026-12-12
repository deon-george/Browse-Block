// Module 1 through Module 6 and Module 10 — popup controls.
import { startDimFlashes } from './dim-flashes.mjs';

startDimFlashes(document.querySelector('.popup-header .dim-flashes'), 2);

// Shared by Module 1 and Module 10 — scan status display.
const statusEl = document.getElementById('status');
// Module 1 — URL scan and warning controls.
const scanBtn = document.getElementById('scanBtn');
const scanResult = document.getElementById('scan-result');
const blockToggle = document.getElementById('blockToggle');
const blockLabel = document.getElementById('blockLabel');
const recentList = document.getElementById('recentList');

let blockingEnabled = true;

// Shared by Module 1 and Module 10 — worker messaging and status updates.
/** Send a message to the background worker and await its response. */
function send(msg) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(msg, (res) => {
      // chrome.runtime.lastError may be set if the worker isn't ready yet.
      if (chrome.runtime.lastError) {
        resolve({ error: chrome.runtime.lastError.message });
      } else {
        resolve(res || {});
      }
    });
  });
}

function setStatus(text, kind) {
  statusEl.textContent = text;
  statusEl.className = 'status ' + (kind || '');
}

function showScanResult(text, tone = '') {
  scanResult.hidden = false;
  scanResult.textContent = text;
  scanResult.dataset.tone = tone;
}

// Module 1 — recent URL scans, model status, and manual scanning.
function renderRecent(recent) {
  recentList.innerHTML = '';
  if (!recent || recent.length === 0) {
    recentList.innerHTML = '<div class="empty">No scans yet.</div>';
    return;
  }
  for (const item of recent) {
    const el = document.createElement('div');
    el.className = 'item';
    const isThreat = item.category === 'High Threat';
    el.innerHTML = `
      <div class="item-info">
        <div class="item-url">${escapeHtml(item.url)}</div>
        <div class="item-meta">
          ${item.category} &#8226; ${(item.confidence * 100).toFixed(1)}% confidence
          &#8226; ${new Date(item.timestamp).toLocaleTimeString()}
        </div>
      </div>
      <div class="item-badge ${isThreat ? '' : 'legit'}">
        ${isThreat ? 'HIGH' : 'OK'}
      </div>
    `;
    recentList.appendChild(el);
  }
}

function escapeHtml(s) {
  if (!s) return '';
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function loadStatus() {
  const res = await send({ type: 'GET_STATUS' });
  if (res.error) {
    setStatus('Extension starting…', '');
    return;
  }
  if (!res.modelReady) {
    setStatus('Model not loaded: ' + (res.modelError || 'unknown'), 'err');
    return;
  }
  setStatus('URL scanner ready', 'ok');
}

async function loadRecent() {
  const res = await send({ type: 'GET_RECENT' });
  renderRecent(res.recent);
}

async function loadSettings() {
  const res = await send({ type: 'GET_SETTINGS' });
  blockingEnabled = res.blockingEnabled !== false;
  blockToggle.checked = blockingEnabled;
  blockLabel.textContent = blockingEnabled
    ? 'Warn on high-threat sites'
    : 'Warnings disabled';
}

// Module 1 through Module 6 — publish one verdict after all checks settle.
async function scanActiveTab() {
  const checks = document.getElementById('checks');
  checks.replaceChildren();
  scanBtn.disabled = true;
  scanBtn.textContent = 'Scanning…';
  showScanResult('Checking current tab…', 'working');
  let timer;
  try {
    const [tab] = await chrome.tabs.query({active:true,currentWindow:true});
    if (!/^https?:/.test(tab?.url)) throw Error('Open an HTTP or HTTPS page to scan.');
    const result = await Promise.race([scanDocument(tab,send),new Promise((_,reject)=>{
      timer=setTimeout(()=>reject(Error('Scan timed out. Try again.')),20000);
    })]);
    for (const row of result.rows) {
      const line=document.createElement('div');
      const value=document.createElement('span');
      value.textContent=row.label;
      value.className = row.level === 2 ? 'risk' : row.level === 1 || row.partial ? 'review' : 'clear';
      line.append(row.name,value);
      checks.append(line);
    }
    showScanResult(result.summary, result.level === 2 ? 'high' : result.level === 1 || result.partial ? 'review' : 'clear');
    await loadRecent();
  } catch (error) {
    showScanResult('Scan incomplete · '+error.message, 'review');
  } finally {
    clearTimeout(timer);
    scanBtn.disabled=false;
    scanBtn.textContent='Scan current tab';
  }
}

scanBtn.addEventListener('click', scanActiveTab);

blockToggle.addEventListener('change', async () => {
  blockingEnabled = blockToggle.checked;
  blockLabel.textContent = blockingEnabled
    ? 'Warn on high-threat sites'
    : 'Warnings disabled';
  await send({ type: 'TOGGLE_BLOCKING', enabled: blockingEnabled });
  setStatus(
    blockingEnabled ? 'Warnings enabled' : 'Warnings disabled',
    ''
  );
});

// Init.
loadStatus();
loadSettings();
loadRecent();

document.querySelector('#reports').onclick = () => chrome.tabs.create({ url: 'http://127.0.0.1:8765/' });
// Module 10 — manual installed-extension scan.
document.querySelector('#inventory').onclick = async () => {
  const button = document.querySelector('#inventory');
  button.disabled = true;
  setStatus('Checking installed extensions…');
  try {
    const response = await send({ type: 'SCAN_INVENTORY' });
    if (response.error) setStatus(response.error, 'err');
    else if (response.matchedThreat) setStatus('Malicious extension detected', 'err');
    else setStatus(response.count + ' installed items checked. Open BB Web for details.', 'ok');
  } finally {
    button.disabled = false;
  }
};
