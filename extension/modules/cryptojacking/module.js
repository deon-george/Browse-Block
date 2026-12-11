// Module 6 — correlate document-scoped metadata across MV3 worker restarts.
import {event,enqueue,recordUsage} from '../../reporting.js';
import {notifyThreat} from '../../alerts.js';

let policyPromise;
function policy() {
  return policyPromise ??= fetch(chrome.runtime.getURL('modules/cryptojacking/policy.json'))
    .then(response=>response.json()).catch(error=>{policyPromise=undefined;throw error;});
}
const stateKey = 'miningDocuments';
let writes = Promise.resolve();

async function observe(context, kind, requestId) {
  const config = await policy();
  const now = Date.now();
  const docs = (await chrome.storage.session.get(stateKey))[stateKey] ?? {};
  for (const [key,value] of Object.entries(docs)) {
    if (now-value.start >= 60000) delete docs[key];
  }
  const key = context.tabId + '/' + context.documentId;
  const state = docs[key] ??= {start:now, signals:{}, requests:[], level:0, revision:0, id:crypto.randomUUID()};
  if (requestId && state.requests.includes(requestId)) return;
  if ((state.signals[kind] ?? 0) >= 3) return;
  if (requestId) state.requests.push(requestId);
  state.signals[kind] = Math.min(3,(state.signals[kind] ?? 0)+1);
  const signals = state.signals;
  const score = Object.keys(signals).reduce((sum,k)=>sum+config.weights[k],0);
  const mining = signals.script || signals.inline || signals.pool;
  const high = signals.pool && (signals.script || signals.inline) && score >= config.high;
  const level = high ? 2 : mining && score >= config.review ? 1 : 0;
  if (level > 0) {
    const verdict = high ? 'High Threat' : 'Suspicious';
    const report = event(6,context.host,verdict,high ? 'Mining client and pool observed together' :
      'Mining-specific indicator observed','Observe resources','Detected',{signals:{...signals},score});
    report.id = state.id;
    report.revision = ++state.revision;
    await enqueue(report);
    if (level > state.level) await recordUsage(6,verdict);
    if (high && level > state.level) await notifyThreat(context.tabId,6,verdict,'Detected',context.documentId);
    state.level = level;
  }
  const keys = Object.keys(docs);
  if (keys.length > 128) delete docs[keys[0]];
  await chrome.storage.session.set({[stateKey]:docs});
}
function queue(context,kind,requestId) {
  const task = writes.then(()=>observe(context,kind,requestId));
  writes = task.catch(console.error);
  return task;
}
export function registerMining() {
  chrome.runtime.onMessage.addListener((msg,sender,respond)=>{
    if (msg.type !== 'MINING_SIGNAL' || sender.id !== chrome.runtime.id || sender.frameId !== 0 ||
        !sender.tab || !sender.documentId || !/^https?:\/\//.test(sender.url) ||
        !['inline','wasm','worker'].includes(msg.kind)) return;
    queue({tabId:sender.tab.id,documentId:sender.documentId,host:new URL(sender.url).hostname},msg.kind)
      .then(()=>respond({stored:true}),()=>respond({stored:false}));
    return true;
  });
  chrome.webRequest.onBeforeRequest.addListener(details=>{
    if (details.tabId < 0 || details.frameId !== 0 || !details.documentId || !/^https?:\/\//.test(details.initiator)) return;
    void policy().then(config=>{
      const url = new URL(details.url);
      let kind;
      if (details.type === 'script' && url.host === config.scriptHost && url.pathname === config.scriptPath) kind='script';
      if (details.type === 'websocket' && url.host === config.poolHost && url.pathname === config.poolPath) kind='pool';
      if (kind) return queue({...details,host:new URL(details.initiator).hostname},kind,details.requestId);
    }).catch(console.error);
  },{urls:['*://coinhive.com/*','ws://ws007.coinhive.com/*','wss://ws007.coinhive.com/*'],types:['script','websocket']});
  chrome.declarativeNetRequest?.onRuleMatchedDebug?.addListener(({rule,request})=>{
    if (rule.rulesetId !== 'mining_resources' || rule.ruleId !== 1 || request.type !== 'script') return;
    const host = new URL(/^https?:\/\//.test(request.initiator) ? request.initiator : request.url).hostname;
    const report = event(6,host,'High Threat','Reviewed mining script request blocked','Block script','Blocked',{ruleId:1});
    void enqueue(report).then(()=>recordUsage(6,'Blocked')).then(()=>
      notifyThreat(request.tabId,6,'High Threat','Blocked',request.frameId === 0 ? request.documentId : undefined)).catch(console.error);
  });
}
