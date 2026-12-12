// Module 6 — mining resource monitoring.
import {registerMining,manualMining} from "./modules/cryptojacking/module.js";
// Module 5 — clickjacking monitoring.
import {registerClickjacking} from "./modules/clickjacking/module.js";
// Module 4 — redirect monitoring.
import {registerRedirects,manualRedirect} from "./modules/redirect/module.js";
// Module 1 — URL phishing entry point.
import { registerUrl } from './modules/url/module.js';
// Module 2 — XSS detection and blocking.
import { registerXss } from "./modules/xss/module.js";
// Module 3 — credential form findings.
import { registerCredentials } from './modules/credentials/module.js';
// Module 10 — extension abuse entry point.
import { registerInventory } from './modules/inventory/module.js';
// Shared by Modules 1, 2, 3, 4 and 10 — report synchronization.
import { sync } from './reporting.js';
import { publishBrowserActivity } from './browser-activity.js';
import { registerWarningExit } from './alerts.js';

// Modules 1, 2, 3, 4 and 10 — register the protection modules.
for (const register of [registerUrl, registerXss, registerCredentials, registerRedirects, registerClickjacking, registerMining, registerInventory]) register();
registerWarningExit();
function syncReports() {
  void sync();
  if (chrome.system?.memory && chrome.system?.storage) void publishBrowserActivity();
}
chrome.alarms.onAlarm.addListener(alarm => { if (alarm.name === 'report-sync') syncReports(); });
let tabActivityTimer;
function sampleAfterTabChange() {
  if (tabActivityTimer || !chrome.system?.memory || !chrome.system?.storage) return;
  tabActivityTimer = setTimeout(() => {
    tabActivityTimer = undefined;
    void publishBrowserActivity({ refreshAfterPending: true });
  }, 1500);
}
chrome.tabs.onCreated?.addListener(sampleAfterTabChange);
chrome.tabs.onActivated?.addListener(sampleAfterTabChange);
chrome.tabs.onRemoved.addListener(sampleAfterTabChange);
chrome.tabs.onUpdated?.addListener((_, change) => {
  if (change.url || change.status === 'complete' || 'discarded' in change || 'frozen' in change) sampleAfterTabChange();
});
async function schedule() {
  if (!(await chrome.alarms.get('report-sync'))) {
    await chrome.alarms.create('report-sync', { periodInMinutes: 1 });
  }
  syncReports();
}
void schedule();

// Module 4 and Module 6 — read only the popup's current document signals.
chrome.runtime.onMessage.addListener((msg,sender,reply)=>{
  if (msg.type !== 'TAB_SIGNALS' || sender.url !== chrome.runtime.getURL('popup.html')) return;
  const {tabId,documentId,url} = msg;
  Promise.all([manualRedirect(tabId,documentId,url).catch(()=>null),
    manualMining(tabId,documentId).catch(()=>null)]).then(([redirect,mining])=>reply({redirect,mining}));
  return true;
});
