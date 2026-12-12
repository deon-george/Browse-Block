import { dashboard } from './reporting.js';
import { modelBufferBytes } from './modules/url/inference.js';

const MAX_TABS = 10000;
const MAX_FRAMES_PER_TAB = 24;
const MAX_DRIVES = 32;
let sampling;
let followUp;

async function readMetric(read) {
  try {
    return await read();
  } catch {
    return null;
  }
}

async function readTab(tab) {
  const { active } = tab;
  if (tab.discarded || tab.frozen) return { active, resources: null, resourceState: 'sleeping' };
  if (!/^https?:/.test(tab.url ?? '')) return { active, resources: null, resourceState: 'restricted' };
  const resources = await readMetric(() => readTabResources(tab.id));
  return resources == null ? { active, resources, resourceState: 'pending' } : { active, resources };
}

async function readFrameResources(tabId, documentId) {
  const send = () => chrome.tabs.sendMessage(tabId, { type: 'BB_RESOURCE_COUNT' }, { documentId });
  try {
    return await send();
  } catch {
    // Extension reloads leave existing documents without a live receiver.
    await chrome.scripting.executeScript({ target: { tabId, documentIds: [documentId] }, files: ['resource-counter.js'] });
    return send();
  }
}

async function readTabResources(tabId) {
  const frames = await chrome.webNavigation.getAllFrames({ tabId });
  const documents = frames.filter(frame => frame.documentLifecycle === 'active'
    && frame.documentId && /^https?:/.test(frame.url));
  if (!documents.some(frame => frame.frameId === 0)) return null;

  documents.sort((a, b) => a.frameId - b.frameId);
  const counts = await Promise.all(documents.slice(0, MAX_FRAMES_PER_TAB).map(({ documentId }) =>
    readMetric(() => readFrameResources(tabId, documentId))
  ));
  const valid = counts.filter(count => Number.isSafeInteger(count) && count >= 0);
  return valid.length ? valid.reduce((total, count) => total + count, 0) : null;
}

async function readTabs() {
  const tabs = (await chrome.tabs.query({}))
    .filter(tab => !tab.incognito)
    .sort((a, b) => a.windowId - b.windowId || a.index - b.index);
  const rows = [];
  for (let i = 0; i < Math.min(tabs.length, MAX_TABS); i += 8) {
    rows.push(...await Promise.all(tabs.slice(i, i + 8).map(readTab)));
  }
  return { count: tabs.length, rows };
}

async function readDrives() {
  const storage = chrome.system.storage;
  const drives = (await storage.getInfo()).slice(0, MAX_DRIVES);
  return Promise.all(drives.map(async ({ id, type, capacity }) => {
    const available = await readMetric(() => storage.getAvailableCapacity(id));
    const free = available?.availableCapacity;
    return { type, capacity: Math.round(capacity), available: free >= 0 && free <= capacity ? Math.round(free) : null };
  }));
}

async function publish() {
  const timestamp = Date.now();
  const [localBytes, memory, drives, tabs] = await Promise.all([
    readMetric(() => chrome.storage.local.getBytesInUse(null)),
    readMetric(() => chrome.system.memory.getInfo()),
    readMetric(readDrives),
    readMetric(readTabs)
  ]);
  const response = await fetch(dashboard + '/api/browser-activity', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      timestamp, localBytes, drives, tabs, resourceScope: 'accessible-frames',
      modelMemoryBytes: modelBufferBytes(),
      systemMemory: memory && { capacity: memory.capacity, available: memory.availableCapacity }
    }),
    signal: AbortSignal.timeout(8000)
  });
  if (!response.ok) throw new Error(`Reporting API returned ${response.status}`);
}

export function publishBrowserActivity({ refreshAfterPending = false } = {}) {
  if (sampling && refreshAfterPending) {
    followUp ??= sampling.then(() => {
      followUp = undefined;
      return publishBrowserActivity();
    });
    return followUp;
  }
  sampling ??= publish().catch(error => console.info('BB Web activity pending:', error.message))
    .finally(() => { sampling = null; });
  return sampling;
}
