import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { publishBrowserActivity } from '../extension/browser-activity.js';
import { loadModel, modelBufferBytes } from '../extension/modules/url/inference.js';

const counter = readFileSync(new URL('../extension/resource-counter.js', import.meta.url), 'utf8');
const model = readFileSync(new URL('../extension/modules/url/model.json', import.meta.url));
assert.equal(modelBufferBytes(), 0);
await loadModel('data:application/json;base64,' + model.toString('base64'));
const modelTrees = JSON.parse(model).learner.gradient_booster.model.trees;
const expectedBytes = modelTrees.reduce((sum, tree) => sum + 28 * tree.left_children.length, 0);
let message, onEntries, pending = 0;
const records = count => Array.from({ length: count });
class Observer {
  static supportedEntryTypes = ['resource'];
  constructor(callback) { onEntries = count => callback({ getEntries: () => records(count) }); }
  observe(options) { assert.equal(options.type, 'resource'); assert.equal(options.buffered, true); }
  takeRecords() { const entries = records(pending); pending = 0; return entries; }
}

runInNewContext(counter, { PerformanceObserver: Observer,
  chrome: { extension: { inIncognitoContext: false },
    runtime: { id: 'self', onMessage: { addListener: handler => { message = handler; } } } } });
onEntries(250);
onEntries(19);
pending = 1;
let count;
const reply = value => { count = value; };
message({ type: 'BB_RESOURCE_COUNT' }, { id: 'self', tab: { id: 1 } }, reply);
assert.equal(count, undefined);
message({ type: 'BB_RESOURCE_COUNT' }, { id: 'self' }, reply);
assert.equal(count, 270);
message({ type: 'BB_RESOURCE_COUNT' }, { id: 'self' }, reply);
assert.equal(count, 270);

const url = 'https://example.test/';
const frame = (frameId, documentLifecycle) => ({ url, frameId, documentLifecycle, documentId: String(frameId) });
const contacted = [];
const injected = [];
globalThis.chrome = {
  storage: { local: { getBytesInUse: async () => 50 } },
  system: {
    memory: { getInfo: async () => ({ capacity: 1000, availableCapacity: 400 }) },
    storage: { getInfo: async () => [] }
  },
  webNavigation: { getAllFrames: async () => [frame(0, 'active'), frame(1, 'active'), frame(2, 'cached'), frame(3, 'active')] },
  scripting: { executeScript: async ({ target, files }) => {
    assert.equal(target.tabId, 1);
    assert.deepEqual(files, ['resource-counter.js']);
    injected.push(...target.documentIds);
  } },
  tabs: {
    query: async () => [
      { id: 1, windowId: 1, index: 0, url, active: true },
      { id: 2, windowId: 1, index: 1, url, active: false, discarded: true },
      { id: 3, windowId: 2, index: 0, url, active: true, incognito: true }
    ],
    sendMessage: async (id, request, { documentId }) => {
      assert.equal(id, 1);
      assert.equal(request.type, 'BB_RESOURCE_COUNT');
      contacted.push(documentId);
      if (documentId === '3') {
        if (!injected.includes(documentId)) throw new Error('Receiver missing');
        return 4;
      }
      return documentId === '0' ? count : 15;
    }
  }
};
let payload;
globalThis.fetch = async (url, { body }) => {
  assert.equal(url, 'http://127.0.0.1:8765/api/browser-activity');
  payload = JSON.parse(body);
  return { ok: true };
};
await publishBrowserActivity();
assert.deepEqual(contacted, ['0', '1', '3', '3']);
assert.deepEqual(injected, ['3']);
assert.equal(payload.resourceScope, 'accessible-frames');
assert.deepEqual(payload.tabs, { count: 2, rows: [
  { active: true, resources: 289 }, { active: false, resources: null, resourceState: 'sleeping' }
] });
assert.equal(payload.modelMemoryBytes, expectedBytes);
assert.deepEqual(payload.systemMemory, { capacity: 1000, available: 400 });
assert.ok(!JSON.stringify(payload).includes('example.test'));

let finishFirstSend;
let sends = 0;
const firstSend = new Promise(resolve => { finishFirstSend = resolve; });
globalThis.fetch = async () => {
  if (++sends === 1) await firstSend;
  return { ok: true };
};
const first = publishBrowserActivity();
const next = publishBrowserActivity({ refreshAfterPending: true });
assert.equal(publishBrowserActivity({ refreshAfterPending: true }), next);
finishFirstSend();
await Promise.all([first, next]);
assert.equal(sends, 2);
console.log('Browser resource counters and frame aggregation passed');
