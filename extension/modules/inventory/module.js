// Module 10 — extension inventory, Sentry verification, and disablement.
import { analyzeExtension } from './risk-analysis.mjs';
import { event, enqueue, recordUsage } from '../../reporting.js';

let database;
let running = Promise.resolve();
async function snapshot() {
  database ??= fetch(chrome.runtime.getURL('sentry/ids.json')).then(r => {
    if (!r.ok) throw new Error('Sentry dataset unavailable');
    return r.json();
  }).catch(e => { database = undefined; throw e; });
  const ids = await database;
  const entries = [];
  const installed = chrome.management.getAll();
  void recordUsage(10, "Installed item lookups attempted");
  for (const item of await installed) {
    const info = { ...item };
    const scoped = info.type === 'extension' && info.id !== chrome.runtime.id;
    const matched = scoped && Object.hasOwn(ids, info.id);
    let sentry = scoped ? 'No ID match' : 'Outside scan scope';
    const { riskLevel, riskScore, riskFactors } = analyzeExtension(info);
    if (matched) {
      sentry = ids[info.id];
      if (info.enabled) {
        const report = event(10, info.id, 'Sentry ID match', sentry, 'Disable extension', 'Disabled',
          { name: info.name, riskScore, riskLevel, riskFactors });
        try {
          const disable = chrome.management.setEnabled(info.id, false);
          void recordUsage(10, "Disable attempts");
          await disable;
          info.enabled = (await chrome.management.get(info.id)).enabled;
          if (info.enabled) throw new Error('Extension is still enabled');
        } catch (error) {
          report.outcome = 'Disable failed';
          report.evidence.error = error.message;
        }
        await enqueue(report);
        sentry += ' · ' + report.outcome;
      } else sentry += ' · Already disabled';
    }
    let warnings;
    void recordUsage(10, "Permission warning lookups attempted");
    try { warnings = await chrome.management.getPermissionWarningsById(info.id); }
    catch (e) { warnings = [e.message]; }
    entries.push({ info, sentry, warnings, analysis: { riskLevel, riskScore, riskFactors } });
  }
  await enqueue({ kind: 'inventory', module: 10, id: crypto.randomUUID(), timestamp: Date.now(), entries });
  return { count: entries.length };
}

function refresh() {
  running = running.catch(() => {}).then(snapshot);
  return running;
}

export function registerInventory() {
  const changed = () => { void refresh().catch(console.error); };
  for (const hook of [chrome.management.onInstalled, chrome.management.onEnabled, chrome.management.onDisabled,
    chrome.management.onUninstalled, chrome.runtime.onInstalled, chrome.runtime.onStartup]) hook.addListener(changed);
  chrome.runtime.onMessage.addListener((msg, sender, respond) => {
    if (msg.type !== 'SCAN_INVENTORY') return;
    refresh().then(respond, e => respond({ error: e.message }));
    return true;
  });
}
