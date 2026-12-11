// Module 1 — URL scanning, navigation warnings, and incident reporting.
import { extractFeatures } from './features.js';
import { loadModel, predict, classify, phishingThreshold } from './inference.js';
import { dashboard, enqueue, event, recordUsage } from '../../reporting.js';
import { notifyThreat } from '../../alerts.js';

const setting = 'bbExtensionModule1_blocking_enabled';
const recent = [];
const latest = new Map();
const warningPage = chrome.runtime.getURL('warning.html');
let model;
function ready() {
  return model ??= loadModel(chrome.runtime.getURL('modules/url/model.json')).catch(error => {
    model = undefined;
    throw error;
  });
}
// Module 4 shares Module 1 inference without recording another scan.
const evaluations = new Map();
export function evaluateUrl(url, documentId) {
  if (!documentId) return infer(url);
  const cached = evaluations.get(documentId);
  if (cached?.url === url) return cached.task;
  const task = infer(url);
  const entry = {url,task};
  evaluations.set(documentId,entry);
  if (evaluations.size > 32) evaluations.delete(evaluations.keys().next().value);
  setTimeout(()=>{if (evaluations.get(documentId)===entry) evaluations.delete(documentId);},15000);
  return task;
}
async function infer(url) {
  const parsed = new URL(url);
  if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('Use an HTTP or HTTPS URL.');
  const { version } = await ready();
  const { feature_vector } = extractFeatures(url);
  const { probability } = predict(feature_vector);
  const result = { url: parsed.hostname, probability, ...classify(probability), timestamp: Date.now() };
  return {result,version,feature_vector,probability};
}
// Module 1 — scan history and explanation evidence.
async function scan(url, documentId) {
  const {result,version,feature_vector,probability} = await evaluateUrl(url, documentId);
  const parsed = new URL(url);
  recent.unshift(result);
  if (recent.length > 50) recent.pop();
  const evidence = { model: version, vector: feature_vector, probability, classificationThreshold: phishingThreshold, classificationComparison: "gt", warningThreshold: phishingThreshold };
  return { result, report: event(1, parsed.hostname, result.category, '', 'Scan', 'Scanned', evidence) };
}
async function settings() {
  return { blockingEnabled: (await chrome.storage.sync.get(setting))[setting] !== false };
}
export async function urlWarningSuppression(url) {
  if (new URL(url).origin === dashboard) return 'BB Web';
  if (!(await settings()).blockingEnabled) return 'URL warnings are switched off';
  if (/\/search\?|\/search\/|q=|search_query=|query=/i.test(url)) return 'Existing search URL exception matched';
}
async function navigate({ url, frameId, tabId, documentId }, token) {
  if (frameId !== 0 || tabId < 0) return;
  if (!/^https?:\/\//i.test(url) || new URL(url).origin === dashboard) return;
  const { result, report } = await scan(url, documentId);
  await recordUsage(1, "Automatic URL scans");
  if (result.category !== 'High Threat') return;
  const bypassKey = 'allow:' + tabId;
  const bypass = (await chrome.storage.session.get(bypassKey))[bypassKey];
  let reason;
  if (bypass?.url === url && bypass.until > Date.now()) {
    await chrome.storage.session.remove(bypassKey);
    reason = 'User chose Visit anyway';
    report.evidence.warningId = bypass.warningId;
  } else reason = await urlWarningSuppression(url);
  if (!reason && latest.get(tabId) !== token) reason = 'Navigation superseded';
  if (reason) {
    await enqueue({ ...report, reason, action: 'Allow', outcome: 'No warning' });
    return;
  }
  report.action = 'Show on-page warning';
  report.reason = 'Phishing score exceeded the 90% warning threshold';
  try {
    const shown = await notifyThreat(tabId, 1, result.category, 'Detected', documentId);
    if (latest.get(tabId) !== token) return;
    await enqueue({ ...report, outcome: shown ? 'Warning shown' : 'Warning unavailable' });
    if (shown) await recordUsage(1, 'On-page warnings shown');
  } catch (error) {
    await enqueue({ ...report, outcome: 'Warning failed', evidence: { ...report.evidence, error: error.message } });
  }
}
// Module 1 — website QR destinations share manual scan inference and TreeSHAP evidence.
function qrSender(sender) {
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || !Number.isInteger(sender.tab?.id) ||
      !sender.documentId || !/^https?:\/\//i.test(sender.url)) throw new Error('Invalid QR source');
}
async function scanQr(msg,sender) {
  qrSender(sender);
  if (typeof msg.url !== 'string' || msg.url.length > 8192 || !/^https?:\/\//i.test(msg.url)) throw new Error('Invalid QR URL');
  const {result,report} = await scan(msg.url);
  report.evidence.source = 'QR code';
  report.evidence.pageHost = new URL(sender.url).hostname;
  report.reason = 'URL decoded from a website QR code';
  if (result.category === 'High Threat' && (await settings()).blockingEnabled) {
    const shown = await notifyThreat(sender.tab.id,1,result.category,'QR detected',sender.documentId);
    report.action = 'Show QR warning';
    report.outcome = shown ? 'Warning shown' : 'Warning unavailable';
    if (shown) await recordUsage(1,'On-page warnings shown');
  }
  await enqueue(report);
  await recordUsage(1,'QR URLs scanned');
  return {ok:true};
}
export function registerUrl() {
  chrome.webNavigation.onBeforeNavigate.addListener(({frameId,tabId}) => {
    if (frameId === 0 && tabId >= 0) latest.set(tabId, Symbol());
  });
  chrome.webNavigation.onCompleted.addListener(details => {
    if (details.frameId !== 0 || details.tabId < 0) return;
    const token = latest.get(details.tabId) ?? Symbol();
    latest.set(details.tabId, token);
    navigate(details, token).catch(console.error);
  });
  chrome.tabs.onRemoved.addListener(id => {
    latest.delete(id);
    void chrome.storage.session.remove(['allow:' + id, 'warning:' + id]);
  });
  const handlers = {
    // Module 1 — inject the packaged decoder only on demand into the requesting document.
    LOAD_QR_DECODER: async (_,sender) => {
      qrSender(sender);
      await chrome.scripting.executeScript({target:{tabId:sender.tab.id,documentIds:[sender.documentId]},
        files:['vendor/html5-qrcode/html5-qrcode.min.js'],world:'ISOLATED'});
      return {ok:true};
    },
    SCAN_QR_URL: scanQr,
    GET_SETTINGS: settings,
    GET_STATUS: async () => { await ready(); return { modelReady: true }; },
    GET_RECENT: () => ({ recent }),
    TOGGLE_BLOCKING: async msg => {
      await chrome.storage.sync.set({ [setting]: Boolean(msg.enabled) });
      return settings();
    },
    SCAN_URL: async msg => {
      const { result, report } = await scan(msg.url);
      await recordUsage(1, "Manual URL scans");
      await enqueue({ ...report, reason: 'Manual URL scan' });
      return { ok: true, result };
    },
    WARNING: async (msg, sender) => {
      const tab = sender.tab?.id;
      const key = 'warning:' + tab;
      const state = (await chrome.storage.session.get(key))[key];
      if (!state || sender.url?.split('#')[0] !== warningPage || msg.id !== state.report.id) {
        throw new Error('This navigation warning has expired.');
      }
      if (msg.visit) {
        await chrome.storage.session.set({ ['allow:' + tab]: { url: state.url, until: Date.now() + 10000, warningId: msg.id } });
        const visit = chrome.tabs.update(tab, { url: state.url });
        void recordUsage(1, "Visit anyway redirects attempted");
        await visit;
      } else {
        await enqueue({ ...state.report, revision: 1, outcome: 'Warning shown' });
      }
      return { url: state.url, probability: state.report.evidence.probability };
    }
  };
  chrome.runtime.onMessage.addListener((msg, sender, respond) => {
    if (!Object.hasOwn(handlers, msg.type)) return;
    Promise.resolve().then(() => handlers[msg.type](msg, sender)).then(respond, e => respond({ error: e.message }));
    return true;
  });
}
