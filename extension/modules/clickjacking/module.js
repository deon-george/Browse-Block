// Module 5 — validate layout findings and record confirmed iframe blocks.
import {enqueue,event,recordUsage} from '../../reporting.js';
import {notifyThreat} from '../../alerts.js';

const validHost = host => typeof host === 'string' && host.length <= 253 && /^[a-z0-9.[\]:_-]*$/.test(host);
async function record(host, evidence, blocked, tab, documentId) {
  const outcome = blocked ? 'Blocked' : 'Detected';
  const verdict = blocked || evidence.overlap && evidence.layout === 'Nearly transparent' ? 'High Threat' : 'Suspicious';
  const reason = blocked ? 'Iframe matched an exact-host blocking rule' : evidence.overlap ?
    'Low-opacity iframe receives pointer hits above a control' : 'Low-opacity positioned iframe has a raised stacking level';
  await enqueue(event(5,host,verdict,reason,blocked ? 'Block iframe' : 'Observe layout',outcome,evidence));
  await recordUsage(5,outcome);
  await notifyThreat(tab,5,verdict,outcome,documentId);
}
export function registerClickjacking() {
  chrome.runtime.onMessage.addListener((msg,sender,respond) => {
    if (msg.type !== 'CLICKJACKING_FINDING' || sender.id !== chrome.runtime.id || !sender.tab ||
        !Number.isInteger(sender.frameId) || sender.frameId < 0 || !/^https?:\/\//.test(sender.url)) return;
    const e = msg.evidence;
    if (!e || Object.keys(e).length !== 6 || !validHost(e.destinationHost) ||
        !['Nearly transparent','Low opacity'].includes(e.layout) || !['Small','Regular'].includes(e.size) ||
        !['positioned','elevated','overlap'].every(k => typeof e[k] === 'boolean') ||
        !(e.overlap || e.positioned && e.elevated)) return;
    record(new URL(sender.url).hostname,e,false,sender.tab.id,sender.frameId === 0 ? sender.documentId : undefined)
      .then(()=>respond({stored:true}),()=>respond({stored:false}));
    return true;
  });
  chrome.declarativeNetRequest?.onRuleMatchedDebug?.addListener(({rule,request}) => {
    if (rule.rulesetId !== 'clickjacking_hosts' || request.type !== 'sub_frame') return;
    const destinationHost = new URL(request.url).hostname;
    const host = /^https?:\/\//.test(request.initiator) ? new URL(request.initiator).hostname : destinationHost;
    void record(host,{destinationHost,ruleId:rule.ruleId},true,request.tabId).catch(console.error);
  });
}
