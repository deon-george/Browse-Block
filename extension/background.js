import { registerUrl } from './modules/url/module.js';
import { registerInventory } from './modules/inventory/module.js';
import { sync } from './reporting.js';

for (const register of [registerUrl, registerInventory]) register();
chrome.alarms.onAlarm.addListener(alarm => { if (alarm.name === 'report-sync') void sync(); });
async function schedule() {
  if (!(await chrome.alarms.get('report-sync'))) {
    await chrome.alarms.create('report-sync', { periodInMinutes: 1 });
  }
  await sync();
}
void schedule();
