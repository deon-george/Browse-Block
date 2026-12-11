// Module 6 — mining resource monitoring.
import {registerMining} from "./modules/cryptojacking/module.js";
// Module 5 — clickjacking monitoring.
import {registerClickjacking} from "./modules/clickjacking/module.js";
// Module 4 — redirect monitoring.
import {registerRedirects} from "./modules/redirect/module.js";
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

// Modules 1, 2, 3, 4 and 10 — register the protection modules.
for (const register of [registerUrl, registerXss, registerCredentials, registerRedirects, registerClickjacking, registerMining, registerInventory]) register();
chrome.alarms.onAlarm.addListener(alarm => { if (alarm.name === 'report-sync') void sync(); });
async function schedule() {
  if (!(await chrome.alarms.get('report-sync'))) {
    await chrome.alarms.create('report-sync', { periodInMinutes: 1 });
  }
  await sync();
}
void schedule();
