// Module 4 — top-frame redirect tracking and local protection.
import '../credentials/data.js';
import '../credentials/detector.js';
import {knownHost} from '../credentials/module.js';
import {evaluateUrl,urlWarningSuppression} from '../url/module.js';
import {enqueue,event,recordUsage} from '../../reporting.js';
import {notifyThreat} from '../../alerts.js';
import {assess} from './detector.js';

const {host,domain} = globalThis.browseBlockCredentialDetector;
const pending = new Map();
function update(id, change) {
  if (!(id >= 0)) return;
  const key = 'redirect:'+id;
  const task = (pending.get(id) || Promise.resolve()).then(async()=>{
    const store = chrome.storage.session;
    const state = (await store.get(key))[key] || {};
    if (!change) return store.remove(key);
    change(state);
    await store.set({[key]:state});
  }).catch(console.error).finally(()=>{if(pending.get(id)===task) pending.delete(id);});
  pending.set(id,task);
}
function hop(from,to,type,at,downgrade=false) {
  return {from,to,type,at:Math.floor(at),downgrade,crossSite:!!from && (domain(from)||from)!==(domain(to)||to)};
}
async function report(d,hops,interaction,blocked) {
  const target = host(d.url);
  const [known,score] = await Promise.all([
    knownHost(target).catch(()=>null),
    blocked ? null : evaluateUrl(d.url,d.documentId).catch(()=>null)
  ]);
  const finding = assess(hops,known,score?.result,interaction,blocked);
  await recordUsage(4,'Chains analyzed');
  if (!finding) return;
  const {verdict,reason,evidence} = finding;
  const warn = !blocked && verdict === 'High Threat' && (known || !(await urlWarningSuppression(d.url)));
  const action = blocked?'Block destination':warn?'Warn':'Record';
  const entry = event(4,target,verdict,reason,action,blocked?'Blocked':'Detected',evidence);
  await enqueue(entry);
  await recordUsage(4,blocked?'Confirmed blocks':verdict);
  if (warn) {
    const frame = await chrome.webNavigation.getFrame({tabId:d.tabId,frameId:0}).catch(()=>null);
    const shown = frame && frame.documentId===d.documentId &&
      await notifyThreat(d.tabId,4,verdict,'Detected',d.documentId);
    await enqueue({...entry,revision:(entry.revision||0)+1,outcome:shown?'Warning shown':'Warning unavailable'});
    if (shown) await recordUsage(4,'Warnings shown');
  }
}
function finish(d,blocked=false) {
  const target = host(d.url);
  if (d.frameId!==0) return;
  if (!target) return update(d.tabId,null);
  update(d.tabId,s=>{
    const at = d.timeStamp ?? Date.now();
    const server = s.http?.at(-1)?.to===target && Math.abs(at-s.http.at(-1).at)<30000 ? s.http : [];
    const first = server[0]?.from || target;
    const flags = d.transitionQualifiers || [];
    const meta = s.meta===first && flags.includes('client_redirect');
    const client = s.page && flags.includes('client_redirect');
    let hops = [];
    if (client) {
      if (at-s.at<30000) hops = s.hops || [];
      hops.push(hop(s.page,first,meta?'Meta refresh':'Client-side',at,
        s.secure && (server.length?s.httpInsecure:d.url.startsWith('http:'))));
    }
    hops.push(...server);
    if (!server.length && flags.includes('server_redirect')) hops.push(hop('',target,'Server',at));
    if (blocked) hops.push(hop('',target,'DNR',at));
    hops = hops.slice(-20);
    const interaction = !!s.input && at-s.input<3000;
    for (const key of Object.keys(s)) delete s[key];
    if (!blocked) Object.assign(s,{page:target,secure:d.url.startsWith('https:'),doc:d.documentId,at,hops});
    if (hops.length) void report(d,hops,interaction,blocked).catch(console.error);
  });
}
export function registerRedirects() {
  chrome.runtime.onMessage.addListener((m,sender)=>{
    if (m?.type!=='BB_REDIRECT_HINT'||sender.frameId!==0||!host(sender.url)) return;
    update(sender.tab?.id,s=>{
      if (sender.documentId!==s.doc || host(sender.url)!==s.page) return;
      if (m.interaction===true) s.input=Date.now();
      else if (typeof m.destination==='string' && m.destination.length<=253 &&
        host('https://'+m.destination)===m.destination) s.meta=m.destination;
    });
  });
  chrome.webRequest.onBeforeRedirect.addListener(d=>{
    const from=host(d.url), to=host(d.redirectUrl);
    if (!from || !to || ![301,302,303,307,308].includes(d.statusCode)) return;
    update(d.tabId,s=>{
      if (s.request!==d.requestId || s.http?.at(-1)?.to!==from) {
        s.http=[];
        s.httpInsecure=d.url.startsWith('http:');
      }
      s.request=d.requestId;
      s.http.push(hop(from,to,'HTTP '+d.statusCode,d.timeStamp,
        d.url.startsWith('https:') && d.redirectUrl.startsWith('http:')));
      s.http=s.http.slice(-20);
    });
  },{urls:['http://*/*','https://*/*'],types:['main_frame']});
  chrome.webNavigation.onCommitted.addListener(d=>finish(d));
  chrome.declarativeNetRequest.onRuleMatchedDebug?.addListener(({rule,request})=>{
    if (rule.rulesetId==='redirect_hosts' && request.type==='main_frame') finish(request,true);
  });
  chrome.tabs.onRemoved.addListener(id=>update(id,null));
}
