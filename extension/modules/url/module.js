// Module 1 — URL scanning, navigation warnings, and incident reporting.
import { extractFeatures } from './features.js';
import { loadModel, predict, classify, phishingThreshold } from './inference.js';
import { dashboard, enqueue, event, recordUsage } from '../../reporting.js';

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
async function scan(url) {
  const parsed = new URL(url);
  if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('Use an HTTP or HTTPS URL.');
  const { version } = await ready();
  const { feature_vector } = extractFeatures(url);
  const { probability } = predict(feature_vector);
  const result = { url: parsed.hostname, probability, ...classify(probability), timestamp: Date.now() };
  recent.unshift(result);
  if (recent.length > 50) recent.pop();
  const evidence = { model: version, vector: feature_vector, probability, classificationThreshold: phishingThreshold, classificationComparison: "gt", warningThreshold: phishingThreshold };
  return { result, report: event(1, parsed.hostname, result.category, '', 'Scan', 'Scanned', evidence) };
}
async function settings() {
  return { blockingEnabled: (await chrome.storage.sync.get(setting))[setting] !== false };
}
async function navigate({ url, frameId, tabId }) {
  if (frameId !== 0 || tabId < 0) return;
  const token = Symbol();
  latest.set(tabId, token);
  if (!/^https?:\/\//i.test(url) || new URL(url).origin === dashboard) return;
  const { result, report } = await scan(url);
  await recordUsage(1, "Automatic URL scans");
  if (result.category !== 'High Threat') return;
  const bypassKey = 'allow:' + tabId;
  const bypass = (await chrome.storage.session.get(bypassKey))[bypassKey];
  const enabled = (await settings()).blockingEnabled;
  let reason;
  if (bypass?.url === url && bypass.until > Date.now()) {
    await chrome.storage.session.remove(bypassKey);
    reason = 'User chose Visit anyway';
    report.evidence.warningId = bypass.warningId;
  } else if (!enabled) reason = 'URL warnings are switched off';
  else if (/\/search\?|\/search\/|q=|search_query=|query=/i.test(url)) reason = 'Existing search URL exception matched';
  else if (latest.get(tabId) !== token) reason = 'Navigation superseded';
  if (reason) {
    await enqueue({ ...report, reason, action: 'Allow', outcome: 'No warning' });
    return;
  }
  report.action = 'Show warning';
  report.reason = 'Phishing score exceeded the 90% warning threshold';
  const key = 'warning:' + tabId;
  await chrome.storage.session.set({ [key]: { url, report } });
  if (latest.get(tabId) !== token) {
    await enqueue({ ...report, outcome: 'Navigation superseded' });
    return;
  }
  try {
    await enqueue({ ...report, outcome: 'Warning requested' });
    if (latest.get(tabId) !== token) {
      await enqueue({ ...report, revision: 1, outcome: 'Navigation superseded' });
      return;
    }
    const redirect = chrome.tabs.update(tabId, { url: warningPage + '#' + report.id });
    void recordUsage(1, "Warning redirects attempted");
    await redirect;
  } catch (error) {
    await enqueue({ ...report, revision: 1, outcome: 'Warning failed', evidence: { ...report.evidence, error: error.message } });
  }
}
export function registerUrl() {
  chrome.webNavigation.onBeforeNavigate.addListener(details => { navigate(details).catch(console.error); });
  chrome.tabs.onRemoved.addListener(id => {
    latest.delete(id);
    void chrome.storage.session.remove(['allow:' + id, 'warning:' + id]);
  });
  const handlers = {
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
