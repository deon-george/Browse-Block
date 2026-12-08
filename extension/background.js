// Module 1 — URL phishing entry point.
import { registerUrl } from './modules/url/module.js';
// Module 10 — extension abuse entry point.
import { registerInventory } from './modules/inventory/module.js';
// Shared by Module 1 and Module 10 — report synchronization.
import { sync } from './reporting.js';

// Module 1 and Module 10 — register both protection modules.
for (const register of [registerUrl, registerInventory]) register();
chrome.alarms.onAlarm.addListener(alarm => { if (alarm.name === 'report-sync') void sync(); });
async function schedule() {
  if (!(await chrome.alarms.get('report-sync'))) {
    await chrome.alarms.create('report-sync', { periodInMinutes: 1 });
  }
  await sync();
}
void schedule();
