// Module 3 — local domain rules, form observation, warning overrides and privacy.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';

const root = new URL('../extension/modules/credentials/', import.meta.url);
const source = path => readFile(new URL(path, root), 'utf8');
const reports = [], listeners = {}, dialogs = [];
let mutated, submissions = 0, currentAction = 'https://collector.example.net/collect?token=private';
const forms = [];
const sensitive = {localName:'input', type:'password', name:'password', autocomplete:'current-password',
  get value(){throw Error('The extension read a password value');}};
const username = {localName:'input', type:'email', name:'email', autocomplete:'email',
  get value(){throw Error('The extension read an email value');}};
const oneTimeCode = {localName:'input', type:'text', name:'otp', autocomplete:'one-time-code',
  get value(){throw Error('The extension read an OTP value');}};
const form = {
  localName:'form', elements:[sensitive,username,oneTimeCode],
  hasAttribute:name=>['action','method'].includes(name),
  getAttribute:name=>name === 'action' ? currentAction : name === 'method' ? 'post' : null,
  querySelectorAll:()=>[], querySelector:()=>({}), closest:()=>null,
  requestSubmit:submitter=>{
    const event = {target:form,submitter,preventDefault(){this.prevented=true;},stopImmediatePropagation(){}};
    listeners.submit(event);
    if (!event.prevented) submissions++;
  }
};
forms.push(form);
function element(tag) {
  const handlers = {};
  return {tag, children:[], style:{}, textContent:'',
    setAttribute(){}, append(...items){this.children.push(...items);},
    addEventListener:(name,fn)=>{handlers[name]=fn;},
    click(){handlers.click?.();}, close(){this.open=false;handlers.close?.();},
    showModal(){this.open=true;}, remove(){}, get handlers(){return handlers;}};
}
const document = {
  title:'GitHub Login', baseURI:'https://login.github-support.example.com/',
  documentElement:{append:item=>{if (item.tag === 'dialog') dialogs.push(item);}},
  createElement:element, querySelectorAll:query=>query==='form'?forms:[],
  addEventListener:(name,fn)=>{listeners[name]=fn;}
};
let leaveTarget;
const location = {hostname:'login.github-support.example.com',protocol:'https:',
  href:'https://login.github-support.example.com/'};
const top = {location:{replace:target=>{leaveTarget=target;}}};
const context = vm.createContext({document,location,window:{opener:null,top},URL,console,
  MutationObserver:class {constructor(fn){mutated=fn;} observe(){}},
  setTimeout,clearTimeout,chrome:{runtime:{sendMessage:async msg=>{
    if (msg.type === 'CREDENTIAL_REPUTATION') return {ready:true,known:msg.destinationHost === 'another.example.net'};
    reports.push(msg);return {stored:true};
  }}}});
for (const file of ['data.js','detector.js','content.js']) vm.runInContext(await source(file),context);
const detector = context.browseBlockCredentialDetector;
assert.equal(detector.domain('a.b.co.uk'),'b.co.uk');
assert.equal(detector.domain('a.github.io'),'a.github.io');
assert.equal(detector.domain('b.github.io'),'b.github.io');
assert.equal(detector.belongs('github.com.evil.com','github.com'),false);
assert.equal(detector.assess({pageHost:'shop.example.com', destinationHost:'auth.example.com',
  pageProtocol:'https:',destinationProtocol:'https:',password:true,username:true,method:'post'}).verdict,'No finding');
assert.equal(detector.assess({pageHost:'shop.example.com', destinationHost:'auth.example.com',
  pageProtocol:'https:',destinationProtocol:'https:',password:true,username:true,method:'post',knownPhishing:true}).verdict,'High Threat');
assert.equal(detector.assess({pageHost:'shop.example.com',destinationHost:'login.microsoftonline.com',
  pageProtocol:'https:',destinationProtocol:'https:',password:false,username:true,method:'post'}).verdict,'Suspicious');
// A form inserted after the initial scan is observed without reading its fields.
const dynamic = {...form, getAttribute:name=>name==='action'?'https://another.example.net/collect':
  name==='method'?'post':null};
forms.push(dynamic);
mutated([{type:'childList',addedNodes:[{nodeType:1,shadowRoot:null,querySelectorAll:()=>[]}]}]);
await new Promise(resolve=>setTimeout(resolve,75));
assert.equal(reports.filter(r=>r.outcome==='Detected').length,2);
assert.ok(reports.some(r=>r.evidence.destinationHost === 'another.example.net' && r.evidence.knownPhishing));
form.requestSubmit();
assert.equal(submissions,0);
assert.equal(dialogs.length,1);
assert.equal(reports[0].outcome,'Detected');
assert.equal(reports[0].evidence.brand,'GitHub');
assert.equal(reports[0].evidence.brandMismatch,true);
assert.equal(reports[0].evidence.otpField,true);
assert.equal(reports[0].evidence.relationship,'Cross site');
assert.ok(!JSON.stringify(reports).includes('private'));
// Changing the destination while the warning is open invalidates the prior consent.
currentAction='https://changed.example.org/collect';
mutated([{type:'attributes',target:form,attributeName:'action'}]);
dialogs[0].children[3].click();
assert.equal(submissions,0);
assert.equal(dialogs.length,2);
dialogs[1].children[3].click();
await new Promise(resolve=>setTimeout(resolve,25));
assert.equal(submissions,1);
await new Promise(resolve=>setTimeout(resolve,75));
assert.ok(reports.some(r=>r.outcome==='Action changed'));
assert.ok(reports.some(r=>r.outcome==='Submitted anyway'));
assert.ok(reports.every(r=>Object.keys(r.evidence).every(key=>!['value','passwordValue','otp'].includes(key))));
form.requestSubmit();
dialogs.at(-1).children[2].click();
assert.equal(leaveTarget,'https://www.google.com/');
assert.equal(submissions,1);
assert.ok(reports.some(r=>r.outcome==='Left page'));
console.log('Module 3 DOM, domain and privacy checks passed');
