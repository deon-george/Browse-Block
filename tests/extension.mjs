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
const local=store(), session=store(), installed=handlers(), message=handlers(), navigation=handlers();
// Module 10 — Sentry dataset and installed-extension fixtures.
const ids=JSON.parse(await readFile(new URL('sentry/ids.json',root)));
const [match,denied]=Object.keys(ids);
const items=[match,denied,'safe','self'].map(id=>({ id, type:'extension', name:id, enabled:true, permissions:['debugger'] }));
// Module 2 — Chrome DNR rule feedback.
const ruleMatch=handlers();
const tabs=new Map();
globalThis.chrome={
  declarativeNetRequest:{onRuleMatchedDebug:ruleMatch},
  runtime:{id:'self',getURL:p=>'chrome-extension://self/'+p,onInstalled:installed,onStartup:handlers(),onMessage:message},
  storage:{local,session,sync:store()}, webNavigation:{onBeforeNavigate:navigation},
  alarms:{onAlarm:handlers(),get:async()=>true},
  tabs:{onRemoved:handlers(),update:async(id,{url})=>tabs.set(id,url)},
  management:{onInstalled:handlers(),onEnabled:handlers(),onDisabled:handlers(),onUninstalled:handlers(),
    getAll:async()=>items, get:async id=>items.find(x=>x.id===id),getPermissionWarningsById:async()=>[],
    setEnabled:async(id,v)=>{if(id===denied)throw Error('Policy denied'); items.find(x=>x.id===id).enabled=v;}}
};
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
// Module 1 — navigation warning, override, and manual URL scan.
assert.equal((await send({type:'GET_STATUS'})).modelReady,true);
const url='http://user@https-bank.fake.example.test:8000//'+'login'.repeat(20)+'?private=secret';
navigation.fire({url,frameId:0,tabId:2});
await until(()=>tabs.has(2));
const warning=tabs.get(2);
const msg={type:'WARNING',id:warning.split('#')[1]};
const sender={tab:{id:2},url:warning};
assert.equal((await send(msg,sender)).url,url);
await send({...msg,visit:true},sender);
assert.equal(tabs.get(2),url);
navigation.fire({url,frameId:0,tabId:2});
await until(async()=>!(await session.get('allow:2'))['allow:2']);
await send({type:'TOGGLE_BLOCKING',enabled:false});
assert.equal((await send({type:'GET_SETTINGS'})).blockingEnabled,false);
const manual = await send({type:'SCAN_URL', url:'http://example.org'});
assert.equal(manual.result.category,'Legitimate');
// Module 2 — accept content-script evidence and browser-confirmed blocks while offline.
const finding = {type:'XSS_FINDING', source:'location.search', sink:'innerHTML', shown:true};
const sourceTab = {id:'self', tab:{id:4}, url:'https://news.example.test/?private=secret'};
assert.equal((await send(finding, sourceTab)).stored, true);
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
assert.equal((await send(credential,{...sourceTab,url:'https://other.example.test/'})).stored,false);
ruleMatch.fire({rule:{rulesetId:'xss_resources',ruleId:1},
  request:{type:'script',url:'https://cdn.jsdelivr.net/example',initiator:'https://news.example.test'}});
await until(async () => (await local.get('chromeUsage')).chromeUsage?.counts[2]?.Blocked === 1);
// Module 10 — manual inventory scan and Sentry disablement.
assert.equal((await send({type:'SCAN_INVENTORY'})).count,4);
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
assert.equal(usage.counts[1]['Warning redirects attempted'], 1);
assert.equal(usage.counts[1]['Visit anyway redirects attempted'], 1);
// Module 10 — inventory action counters and disable outcomes.
assert.equal(usage.counts[10]['Installed item lookups attempted'], 1);
assert.equal(usage.counts[10]['Permission warning lookups attempted'], 4);
assert.equal(usage.counts[10]['Disable attempts'], 2);
assert.ok(sent.some(x=>x.outcome==='Disabled'));
assert.ok(sent.some(x=>x.outcome==='Disable failed'));
// Module 1 — warning report and URL data handling.
assert.ok(sent.some(x=>x.reason==='User chose Visit anyway'));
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
console.log('Worker integration passed');
if(process.argv.includes('--fixture')) console.log(JSON.stringify([incident, sent.find(x=>x.verdict==='Legitimate'), usage, scripts, credentials]));
