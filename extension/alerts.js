// Shared by Modules 1–9 — notify the current tab after a validated high-threat action.
const supported = new Set([1, 2, 3, 4, 5, 6, 7, 8, 9]);
const actions = new Set(['QR detected','Detected', 'Action changed', 'Warning shown', 'Blocked',
  'Prevented', 'Submitted anyway']);
const injecting = new Map();
const leavingTabs = new Set();

async function leaveWarning(tabId) {
  try {
    await chrome.tabs.goBack(tabId);
  } catch {
    await chrome.tabs.update(tabId, {url: 'chrome://newtab/'});
  }
}

export function registerWarningExit() {
  chrome.runtime.onMessage.addListener((message, sender, reply) => {
    const tabId = sender.tab?.id;
    if (message?.type !== 'BB_LEAVE_WARNING' || sender.id !== chrome.runtime.id ||
        !Number.isInteger(tabId) || tabId < 0) return;
    if (leavingTabs.has(tabId)) {
      reply({ok: true});
      return;
    }
    leavingTabs.add(tabId);
    leaveWarning(tabId).then(() => reply({ok: true}), () => reply({ok: false}))
      .finally(() => leavingTabs.delete(tabId));
    return true;
  });
}

async function ensureReceiver(tabId, documentId) {
  const key = documentId ?? tabId;
  if (!injecting.has(key)) {
    const pending = chrome.scripting.executeScript({
      target:{tabId,...(documentId ? {documentIds:[documentId]} : {frameIds:[0]})},
      files:['alert-content.js'], world:'ISOLATED'
    }).finally(() => injecting.delete(key));
    injecting.set(key, pending);
  }
  await injecting.get(key);
}

async function deliver(tabId, message, documentId) {
  const target = documentId ? {documentId} : {frameId:0};
  try {
    await chrome.tabs.sendMessage(tabId, message, target);
    return true;
  } catch {
    // An existing tab may not have the newly added manifest content script yet.
    try {
      await ensureReceiver(tabId, documentId);
      await chrome.tabs.sendMessage(tabId, message, target);
      return true;
    } catch {
      // The tab may have navigated or may not accept content scripts.
      return false;
    }
  }
}

export async function notifyThreat(tabId, moduleId, verdict, outcome, documentId) {
  if (!Number.isInteger(tabId) || tabId < 0 || !supported.has(moduleId) ||
      verdict !== 'High Threat' || !actions.has(outcome)) return false;
  const message = {type:'BB_THREAT_ALERT', moduleId, outcome};
  return deliver(tabId, message, documentId);
}
