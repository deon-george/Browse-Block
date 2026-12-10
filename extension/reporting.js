// Shared by Modules 1, 2, 3, 4 and 10 — usage counters, incident reports, and the retry queue.
// Each report has its own durable key. New reports can arrive while an older batch uploads.
export const dashboard = 'http://127.0.0.1:8765';
let syncing;
const usageKey = 'chromeUsage';
let usageWrite = Promise.resolve();
let syncedUsageRevision = 0;

export function recordUsage(module, action) {
  usageWrite = usageWrite.then(async () => {
    const stored = (await chrome.storage.local.get(usageKey))[usageKey];
    const snapshot = stored ?? { kind: 'usage', id: crypto.randomUUID(), revision: 0, counts: {} };
    const actions = snapshot.counts[module] ??= {};
    actions[action] = (actions[action] ?? 0) + 1;
    snapshot.revision++;
    await chrome.storage.local.set({ [usageKey]: snapshot });
    void sync();
  }).catch(error => console.info('BB Web usage recording failed:', error.message));
  return usageWrite;
}

async function sendReport(report) {
  const response = await fetch(dashboard + '/api/reports', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(report), signal: AbortSignal.timeout(8000)
  });
  if (!response.ok) throw new Error('Reporting API returned ' + response.status);
}

export async function enqueue(report) {
  await chrome.storage.local.set({ ['report:' + report.id + ':' + (report.revision || 0)]: report });
  void sync();
}

async function flush() {
  const keys = (await chrome.storage.local.getKeys()).filter(k => k.startsWith('report:'));
  for (let i = 0; i < keys.length; i += 20) {
    const batch = await chrome.storage.local.get(keys.slice(i, i + 20));
    for (const [key, report] of Object.entries(batch)) {
      await sendReport(report);
      await chrome.storage.local.remove(key);
    }
  }
  const usage = (await chrome.storage.local.get(usageKey))[usageKey];
  if (usage && usage.revision > syncedUsageRevision) {
    await sendReport(usage);
    syncedUsageRevision = usage.revision;
  }
}

export function sync() {
  syncing ??= flush().catch(error => console.info('BB Web sync pending:', error.message))
    .finally(() => { syncing = null; });
  return syncing;
}

export function event(module, target, verdict, reason, action, outcome, evidence = {}) {
  return { id: crypto.randomUUID(), timestamp: Date.now(), module, target, verdict,
    reason, action, outcome, evidence, kind: 'incident' };
}
