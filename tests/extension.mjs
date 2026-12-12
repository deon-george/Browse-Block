// Exercise the actual worker entry point with an isolated Chrome API double.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import {gunzipSync} from 'node:zlib';
const root = new URL('../extension/', import.meta.url);
const handlers = () => {
  const list = [];
  return { addListener: fn=>list.push(fn), fire: (...args)=>list.forEach(fn=>fn(...args)) };
};
const store = () => {
  const data = {};
  return {
    get: async k=>Object.fromEntries((Array.isArray(k)?k:[k]).filter(i=>i in data).map(i=>[i,data[i]])),
    getKeys: async()=>Object.keys(data), set: async obj=>Object.assign(data,obj),
    remove: async keys=>[].concat(keys).forEach(k=>delete data[k])
  };
};
// Module 4 — simulate main-frame navigation events.
const committed=handlers(), redirected=handlers(), documents=new Map();
const local=store(), session=store(), installed=handlers(), message=handlers(), navigation=handlers(), completed=handlers();
// Module 10 — Sentry dataset and installed-extension fixtures.
const ids=JSON.parse(await readFile(new URL('sentry/ids.json',root)));
const [match,denied]=Object.keys(ids);
const items=[match,denied,'safe','self'].map(id=>({ id, type:'extension', name:id, enabled:true, permissions:['debugger'] }));
// Module 2 — Chrome DNR rule feedback.
const ruleMatch=handlers();
const tabs=new Map(), alerts=[], injections=[];
const previousPages=new Map([[90,'https://previous.example.test/']]);
let alertReceiverReady=true;
globalThis.chrome={
  action:{setBadgeBackgroundColor:async()=>{},setBadgeText:async({text})=>{badge=text;},
    setTitle:async()=>{}},
  declarativeNetRequest:{onRuleMatchedDebug:ruleMatch},
  runtime:{id:'self',getURL:p=>'chrome-extension://self/'+p,onInstalled:installed,onStartup:handlers(),onMessage:message},
  storage:{local,session,sync:store()}, webRequest:{onBeforeRequest:handlers(),onBeforeRedirect:redirected}, webNavigation:{onCommitted:committed,onBeforeNavigate:navigation,onCompleted:completed},
  alarms:{onAlarm:handlers(),get:async()=>true},
  tabs:{onRemoved:handlers(),update:async(id,{url})=>tabs.set(id,url),
    goBack:async id=>{
      if (!previousPages.has(id)) throw Error('No previous page');
      tabs.set(id,previousPages.get(id));
    },
    sendMessage:async(id,msg,options)=>{
      if (!alertReceiverReady) throw Error('Could not establish connection. Receiving end does not exist.');
      alerts.push({id,msg,options});
    }},
  scripting:{executeScript:async options=>{injections.push(options);alertReceiverReady=true;}},
  management:{onInstalled:handlers(),onEnabled:handlers(),onDisabled:handlers(),onUninstalled:handlers(),
    getAll:async()=>items, get:async id=>items.find(x=>x.id===id),getPermissionWarningsById:async()=>[],
    setEnabled:async(id,v)=>{if(id===denied)throw Error('Policy denied'); items.find(x=>x.id===id).enabled=v;}}
};
let badge;
committed.addListener(({tabId,frameId,documentId})=>{if(frameId===0) documents.set(tabId,documentId);});
chrome.webNavigation.getFrame=async({tabId})=>({documentId:documents.get(tabId)});
let online=false;
const sent=[];
globalThis.fetch=async (url, options)=>{
  if(url.startsWith('chrome-extension:')) return new Response(await readFile(new URL(new URL(url).pathname.slice(1),root)));
  if(!online) throw Error('Offline test');
  sent.push(JSON.parse(options.body));
  return new Response('{}');
};
// Module 1 — URL phishing classification threshold.
const { classify } = await import('../extension/modules/url/inference.js');
assert.equal(classify(0.8999).category, 'Legitimate');
assert.equal(classify(0.9).category, 'Legitimate');
assert.equal(classify(0.9001).category, 'High Threat');
await import('../extension/background.js');
const send=(msg,sender={})=>new Promise(resolve=>message.fire(msg,sender,resolve));
const until=async fn=>{for(let n=0;n<100;n++){if(await fn())return;await new Promise(r=>setTimeout(r,10));}assert.fail('Timed out');};
// Shared warning exit uses the sender tab's own history and Chrome's New Tab fallback.
const leave={type:'BB_LEAVE_WARNING'};
message.fire(leave,{id:'other-extension',tab:{id:91}},()=>assert.fail('Untrusted exit request accepted'));
assert.equal(tabs.has(91),false);
assert.deepEqual(await send(leave,{id:'self',tab:{id:90}}),{ok:true});
assert.equal(tabs.get(90),'https://previous.example.test/');
assert.deepEqual(await send(leave,{id:'self',tab:{id:91}}),{ok:true});
assert.equal(tabs.get(91),'chrome://newtab/');
// Module 1 — on-site navigation warning and manual URL scan.
assert.equal((await send({type:'GET_STATUS'})).modelReady,true);
const url='http://user@https-bank.fake.example.test:8000//'+'login'.repeat(20)+'?private=secret';
navigation.fire({url,frameId:0,tabId:2});
completed.fire({url,frameId:0,tabId:2});
await until(()=>alerts.some(a=>a.id===2 && a.msg.moduleId===1 && a.msg.outcome==='Detected'));
await until(async()=>(await local.get('chromeUsage')).chromeUsage?.counts[1]?.['On-page warnings shown']===1);
assert.equal(tabs.has(2),false);
alerts.length=0;
await send({type:'TOGGLE_BLOCKING',enabled:false});
navigation.fire({url,frameId:0,tabId:2});
completed.fire({url,frameId:0,tabId:2});
await until(async()=>(await local.get('chromeUsage')).chromeUsage?.counts[1]?.['Automatic URL scans']===2);
assert.equal((await send({type:'GET_SETTINGS'})).blockingEnabled,false);
const manual = await send({type:'SCAN_URL', url:'http://example.org'});
assert.equal(manual.result.category,'Legitimate');
// Module 2 — accept content-script evidence and browser-confirmed blocks while offline.
const finding = {type:'XSS_FINDING', source:'location.search', sink:'innerHTML', shown:true};
const sourceTab = {id:'self', tab:{id:4}, url:'https://news.example.test/?private=secret'};
assert.equal((await send(finding, sourceTab)).stored, true);
assert.deepEqual(alerts.at(-1),{id:4,msg:{type:'BB_THREAT_ALERT',moduleId:2,outcome:'Warning shown'},options:{frameId:0}});
// Module 2 — an older open tab has no alert receiver until it is injected.
alertReceiverReady=false;
const {notifyThreat} = await import('../extension/alerts.js');
await notifyThreat(4, 2, 'High Threat', 'Detected');
assert.deepEqual(injections,[{target:{tabId:4,frameIds:[0]},files:['alert-content.js'],world:'ISOLATED'}]);
assert.deepEqual(alerts.pop(),{id:4,msg:{type:'BB_THREAT_ALERT',moduleId:2,outcome:'Detected'},options:{frameId:0}});
// Modules 4–9 — future detectors use the same allowlisted alert entry point.
await notifyThreat(4, 7, 'Suspicious', 'Blocked');
await notifyThreat(4, 10, 'High Threat', 'Blocked');
await notifyThreat(4, 7, 'High Threat', 'arbitrary page string');
assert.equal(alerts.length,1);
await notifyThreat(4, 7, 'High Threat', 'Blocked');
assert.deepEqual(alerts.pop(),{id:4,msg:{type:'BB_THREAT_ALERT',moduleId:7,outcome:'Blocked'},options:{frameId:0}});
// Module 3 — worker loads one compressed exact-match shard without sending form values.
for (const bucket of ['00','1f','3f']) {
  const listedHost = gunzipSync(await readFile(new URL('modules/credentials/known_hosts/'+bucket+'.txt.gz',root)))
    .toString('utf8').split('\n')[0];
  assert.equal((await send({type:'CREDENTIAL_REPUTATION',pageHost:'news.example.test',destinationHost:listedHost},sourceTab)).known,true);
}
const listedHost = gunzipSync(await readFile(new URL('modules/credentials/known_hosts/00.txt.gz',root)))
  .toString('utf8').split('\n')[0];
assert.equal((await send({type:'CREDENTIAL_REPUTATION',pageHost:'news.example.test',destinationHost:'github.com'},sourceTab)).known,false);
assert.equal((await send({type:'CREDENTIAL_REPUTATION',pageHost:'news.example.test',destinationHost:listedHost,value:'secret'},sourceTab)).ready,false);
// Module 3 — only bounded hostname and categorical evidence can enter the queue.
const credentialEvidence={pageHost:'news.example.test',destinationHost:'collector.example.com',
  relationship:'Cross site',brand:'GitHub',brandMismatch:true,knownPhishing:false,password:true,otpField:false,
  username:true,loginButton:true,modal:false,popup:false,actionChanged:false,insecure:false,
  badTarget:false,getPassword:false,method:'post'};
const credential={type:'CREDENTIAL_FINDING',verdict:'High Threat',outcome:'Warning shown',evidence:credentialEvidence};
assert.equal((await send({...credential,evidence:{...credentialEvidence,passwordValue:'do not save'}},sourceTab)).stored,false);
assert.equal((await send(credential,sourceTab)).stored,true);
assert.deepEqual(alerts.at(-1),{id:4,msg:{type:'BB_THREAT_ALERT',moduleId:3,outcome:'Warning shown'},options:{frameId:0}});
assert.equal((await send(credential,{...sourceTab,url:'https://other.example.test/'})).stored,false);
ruleMatch.fire({rule:{rulesetId:'xss_resources',ruleId:1},
  request:{tabId:4,type:'script',url:'https://cdn.jsdelivr.net/example',initiator:'https://news.example.test'}});
await until(async () => (await local.get('chromeUsage')).chromeUsage?.counts[2]?.Blocked === 1);
await until(() => alerts.some(a => a.msg.moduleId === 2 && a.msg.outcome === 'Blocked'));
assert.equal(alerts.length,3);
// Module 10 — manual inventory scan and Sentry disablement.
assert.deepEqual(await send({type:'SCAN_INVENTORY'}),{count:4,matchedThreat:true});
assert.equal(badge,'!');
assert.equal(items[0].enabled,false);
assert.equal(items[2].enabled,true);
assert.ok((await local.getKeys()).length>=5);
// Fresh module instance simulates a stopped worker waking up with the same durable queue.
await until(async () => (await local.get("chromeUsage")).chromeUsage?.counts[10]?.["Disable attempts"] === 2);
await new Promise(resolve => setImmediate(resolve));
await (await import("../extension/reporting.js")).sync();
online=true;
await (await import('../extension/reporting.js?restart')).sync();
assert.deepEqual(await local.getKeys(), ['chromeUsage']);
const usage = sent.find(report => report.kind === 'usage');
// Module 1 — URL scan and navigation action counters.
assert.equal(usage.counts[1]['Automatic URL scans'], 2);
assert.equal(usage.counts[1]['Manual URL scans'], 1);
assert.equal(usage.counts[1]['On-page warnings shown'], 1);
// Module 10 — inventory action counters and disable outcomes.
assert.equal(usage.counts[10]['Installed item lookups attempted'], 1);
assert.equal(usage.counts[10]['Permission warning lookups attempted'], 4);
assert.equal(usage.counts[10]['Disable attempts'], 2);
assert.ok(sent.some(x=>x.outcome==='Disabled'));
assert.ok(sent.some(x=>x.outcome==='Disable failed'));
// Module 1 — warning report and URL data handling.
assert.ok(sent.some(x=>x.reason==='URL warnings are switched off'));
assert.ok(!JSON.stringify(sent).includes('private=secret'));
const incident=sent.find(x=>x.module===1 && x.outcome==='Warning shown');
assert.ok(incident.evidence.probability>0.9);
// Module 2 — both queued outcomes survive worker restart.
const scripts = sent.filter(r => r.module === 2);
assert.equal(scripts.length, 2);
assert.ok(scripts.every(r => r.target === 'news.example.test'));
assert.equal(scripts.find(r => r.outcome === 'Blocked').evidence.ruleId, 1);
assert.equal(scripts.find(r => r.outcome === 'Warning shown').evidence.source, 'location.search');
// Module 3 — the queued report carries only the approved evidence fields.
const credentials = sent.filter(r => r.module === 3);
assert.equal(credentials.length,1);
assert.deepEqual(credentials[0].evidence,credentialEvidence);
assert.equal(credentials[0].target,'news.example.test');
assert.equal(usage.counts[3]['Warning shown'],1);
// Module 10 — inventory report and Sentry outcomes.
const snapshot = sent.find(report => report.kind === 'inventory');
const checks = Object.fromEntries(snapshot.entries.map(entry => [entry.info.id, entry.sentry]));
assert.equal(checks[match], ids[match] + ' · Disabled');
assert.equal(checks[denied], ids[denied] + ' · Disable failed');
assert.equal(checks.safe, 'No ID match');
assert.equal(checks.self, 'Outside scan scope');
// Module 4 — delayed meta refresh, HTTP chain, privacy and independent DNR evidence.
const top = {tabId:31,frameId:0,documentId:"source",timeStamp:100};
committed.fire({...top,url:"https://start.example/"});
message.fire({type:"BB_REDIRECT_HINT",destination:"middle.example"},{tab:{id:31},frameId:0,documentId:"source",url:"https://start.example/"});
redirected.fire({...top,requestId:"r",timeStamp:41000,url:"https://middle.example/?private",redirectUrl:"http://end.example/",statusCode:307});
committed.fire({...top,timeStamp:41001,documentId:"end",url:"http://end.example/",transitionQualifiers:["client_redirect","server_redirect"]});
await until(()=>sent.some(x=>x.module===4));
const chain=sent.find(x=>x.module===4);
assert.deepEqual(chain.evidence.hops.map(h=>h.type),["Meta refresh","HTTP 307"]);
assert.ok(!JSON.stringify(chain).includes("private"));
// Module 4 — score-based redirects warn on the destination document when URL warnings are enabled.
await send({type:'TOGGLE_BLOCKING',enabled:true});
committed.fire({...top,tabId:33,url,documentId:'redirect-destination',transitionQualifiers:['server_redirect']});
await until(()=>alerts.some(a=>a.id===33 && a.msg.moduleId===4 &&
  a.msg.outcome==='Detected' && a.options.documentId==='redirect-destination'));
await until(()=>sent.some(x=>x.module===4 && x.outcome==='Warning shown'));
ruleMatch.fire({rule:{rulesetId:"redirect_hosts",ruleId:1}, request:{...top,tabId:32,type:"main_frame",url:"https://blocked.example/"}});
await until(()=>sent.some(x=>x.module===4 && x.outcome==="Blocked"));
// Module 5 — record validated layout evidence and separate DNR outcomes.
const frameEvidence = {destinationHost:'embed.example',layout:'Nearly transparent',size:'Regular',
  positioned:true,elevated:true,overlap:true};
assert.equal((await send({type:'CLICKJACKING_FINDING',evidence:frameEvidence},
  {...sourceTab,frameId:0,documentId:'frame-page'})).stored,true);
await until(()=>sent.some(x=>x.module===5 && x.verdict==='High Threat'));
assert.ok(alerts.some(a=>a.msg.moduleId===5 && a.options.documentId==='frame-page'));
ruleMatch.fire({rule:{rulesetId:'clickjacking_hosts',ruleId:1},
  request:{tabId:32,type:'sub_frame',url:'https://blocked.example/',initiator:'https://news.example'}});
await until(()=>sent.some(x=>x.module===5 && x.outcome==='Blocked'));
// Module 6 — ordinary compute stays quiet, independent mining signals escalate.
const miningSender = {...sourceTab,frameId:0,documentId:'compute-page'};
const miningSignal = kind => send({type:'MINING_SIGNAL',kind},miningSender);
await miningSignal('wasm');
await miningSignal('worker');
assert.ok(!sent.some(x=>x.module===6));
await miningSignal('inline');
await until(()=>sent.some(x=>x.module===6 && x.verdict==='Suspicious'));
const poolRequest = {url:'wss://ws007.coinhive.com/proxy',type:'websocket',tabId:4,frameId:0,
  initiator:'https://news.example.test',requestId:'pool1'};
chrome.webRequest.onBeforeRequest.fire({...poolRequest,documentId:'different-page'});
await until(()=>sent.some(x=>x.module===6 && x.evidence.signals?.pool));
assert.ok(!alerts.some(a=>a.msg.moduleId===6));
chrome.webRequest.onBeforeRequest.fire({...poolRequest,documentId:'compute-page'});
await until(()=>alerts.some(a=>a.msg.moduleId===6 && a.options.documentId==='compute-page'));
ruleMatch.fire({rule:{rulesetId:'mining_resources',ruleId:1},request:{tabId:4,type:'script',
  url:'https://unit.test/inert.js',initiator:'https://news.example.test'}});
await until(()=>sent.some(x=>x.module===6 && x.outcome==='Blocked'));
// Module 4 and Module 6 — manual signals cannot leak across documents.
const signals = (tabId,documentId,url)=>send({type:'TAB_SIGNALS',tabId,documentId,url},
  {url:chrome.runtime.getURL('popup.html')});
assert.equal((await signals(33,'redirect-destination',url)).redirect,2);
assert.equal((await signals(33,'other',url)).redirect,null);
assert.equal((await signals(4,'compute-page',miningSender.url)).mining,2);
assert.equal((await signals(4,'other',miningSender.url)).mining,0);
// Module 1 — QR scans return a hostname and verdict to the source document.
const qr = await send({type:'SCAN_QR_URL',url},miningSender);
assert.equal(qr.category,'High Threat');
assert.equal(qr.host,new URL(url).hostname);
console.log('Worker integration passed');
if(process.argv.includes('--fixture')) console.log(JSON.stringify([incident, sent.find(x=>x.verdict==='Legitimate'), usage, scripts, credentials]));
