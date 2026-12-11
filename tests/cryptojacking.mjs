// Module 6 — exercise content observer metadata and the production DNR match scope.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';

const root = new URL('../extension/modules/cryptojacking/',import.meta.url);
const read = name=>readFile(new URL(name,root),'utf8');
const signals = [];
let observeResources, observeChanges;
const script = {localName:'script',nodeType:1,src:'',type:'',textContent:'const miner = 0;'};
const context = vm.createContext({
  document:{querySelectorAll:()=>[script],baseURI:'https://example.test/'},URL,performance,
  MutationObserver:class {constructor(fn){observeChanges=fn;} observe(){}},
  PerformanceObserver:class {constructor(fn){observeResources=fn;} observe(){}},
  chrome:{runtime:{sendMessage:async msg=>signals.push(msg.kind)}}
});
vm.runInContext(await read('content.js'),context);
assert.deepEqual(signals,[]);
observeResources({getEntries:()=>[
  {name:'/codec.wasm?private',initiatorType:'fetch'},
  {name:'/worker.js',initiatorType:'worker'},
  {name:'/unknown.js',initiatorType:'script'}
]});
assert.deepEqual(signals,['wasm','worker']);
script.textContent='/* Example documentation mentions new CoinHive.Anonymous( */';
observeChanges([{target:script,addedNodes:[]}]);
observeChanges([{target:script,addedNodes:[]}]);
assert.deepEqual(signals,['wasm','worker','inline']);

const policy = JSON.parse(await read('policy.json'));
const [rule] = JSON.parse(await read('rules.json'));
const matches = new RegExp(rule.condition.regexFilter);
const resource = 'https://'+policy.scriptHost+policy.scriptPath;
assert.deepEqual(rule.condition.resourceTypes,['script']);
assert.equal(rule.action.type,'block');
assert.ok(matches.test(resource+'?version=1'));
assert.ok(!matches.test(resource+'.other'));
assert.ok(!matches.test(resource.replace(policy.scriptHost,policy.scriptHost+'.test')));
console.log('Module 6 observer and rule scope passed');
