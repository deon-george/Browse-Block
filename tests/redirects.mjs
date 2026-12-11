// Module 4 — behavioural signals never block a benign destination alone.
import assert from 'node:assert/strict';
import {assess} from '../extension/modules/redirect/detector.js';
const hops = ['a','b','c'].map((from,i)=>({from,to:'bcd'[i],at:i*100,crossSite:true}));
assert.equal(assess(hops.slice(0,1),false,null,true),null);
assert.equal(assess(hops,false,null,false).verdict,'Suspicious');
assert.equal(assess(hops,true,null,false).verdict,'High Threat');
assert.equal(assess(hops,false,{category:'High Threat'},true).verdict,'High Threat');
assert.equal(assess([...hops,{from:'d',to:'a',at:20000}],false,null,false).verdict,'Suspicious');
// Module 4 — initial and dynamically inserted refresh declarations.
const messages=[];
let callback;
const meta={nodeType:1,localName:'meta',namespaceURI:'http://www.w3.org/1999/xhtml',httpEquiv:'Refresh',content:'0; URL=https://end.test/?private',querySelectorAll:()=>[]};
globalThis.chrome={runtime:{sendMessage:async m=>messages.push(m)}};
globalThis.document={baseURI:'https://start.test/',querySelectorAll:()=>[meta]};
const listeners = {};
globalThis.addEventListener=(name,fn)=>{listeners[name]=fn;};
globalThis.MutationObserver=class {constructor(fn){callback=fn;} observe(){}};
await import('../extension/modules/redirect/content.js');
callback([{addedNodes:[{...meta,content:'60;url=/relative'}]}]);
assert.deepEqual(messages.map(m=>m.destination),['end.test','start.test']);
assert.ok(!JSON.stringify(messages).includes('private'));

// Module 4 — unrelated elements and a stale content script after extension reload.
callback([{addedNodes:[{nodeType:1,localName:'svg',httpEquiv:{},querySelectorAll:()=>[]}]}]);
assert.equal(messages.length,2);
chrome.runtime.sendMessage = () => {throw Error('Extension context invalidated.');};
assert.doesNotThrow(()=>listeners.click({isTrusted:true}));
console.log('Redirect checks passed');
