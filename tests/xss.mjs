// Module 2 — run the manifest's content scripts in an isolated document double.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';

const root = new URL('../extension/', import.meta.url);
const read = path => readFile(new URL(path,root),'utf8');
const manifest = JSON.parse(await read('manifest.json'));
const reports = [];
let observe, flush, warning;
const script = {localName:'script', nodeType:1, type:'module', hasAttribute:()=>false, textContent:''};
const document = {
  querySelectorAll:()=>[script], documentElement:{append(element){if (element.tag==='dialog') warning=element;}},
  createElement:tag=>({tag,style:{},setAttribute(){},append(...children){this.children=children;},
    remove(){},addEventListener(){},showModal(){this.open=true;}})
};
const context = vm.createContext({
  document, URL, window:{}, location:{hostname:'unit.test', protocol:'https:', href:'https://unit.test/'}, Node:{ELEMENT_NODE:1},
  MutationObserver:class {constructor(fn){observe=fn;} observe(){}},
  setTimeout:fn=>{flush=fn; return 1;},
  chrome:{runtime:{sendMessage:async msg=>{reports.push(msg);return {stored:true};}}}
});
const scripts = manifest.content_scripts.find(entry => entry.js?.includes('modules/xss/content.js'));
for (const path of scripts.js) vm.runInContext(await read(path),context);
flush();
const inspect = context.browseBlockInspectScript;
assert.equal(inspect('const message = "node.innerHTML = location.search";'),null);
assert.equal(inspect('node.innerHTML = sanitize(location.search);'),null);
assert.equal(inspect('node.textContent = location.hash;'),null);
assert.equal(inspect('/* eval(location.search) */'),null);
assert.equal(inspect('const view = /eval(location.search)/;'),null);
// This function is parsed only. No fixture executes page input.
script.textContent = 'function review(node) { node.innerHTML = location.search; }';
const mutate = () => observe([{target:script, addedNodes:[]}]);
mutate(); mutate(); flush();
assert.equal(reports.length,1);
assert.equal(reports[0].shown,true);
mutate(); flush();
assert.equal(reports.length,1);
context.location.href += 'another-route';
mutate(); flush();
assert.equal(reports.length,2);
assert.equal(reports[1].shown,false);
script.hasAttribute = name => name === 'src';
script.src = 'https://cdn.example.test/app.js';
mutate(); flush();
assert.equal(reports.length,2);
script.src = 'http://cdn.example.test/app.js';
mutate(); flush();
assert.equal(reports[2].source,'insecure external URL');
assert.equal(reports[2].shown,false);
warning.children[2].onclick();
assert.equal(reports.at(-1).type,'BB_LEAVE_WARNING');
const rules = JSON.parse(await read(manifest.declarative_net_request.rule_resources[0].path));
const [rule] = rules;
assert.equal(rule.action.type,'block');
assert.deepEqual(rule.condition.resourceTypes,['script']);
const matches = new RegExp(rule.condition.regexFilter);
const prefix = 'https://cdn.jsdelivr.net/npm/@ledgerhq/connect-kit@1.1.';
for (const version of [5,6,7]) assert.ok(matches.test(prefix + version + '/dist/index.js'));
for (const version of [4,8,70]) assert.ok(!matches.test(prefix + version + '/dist/index.js'));
console.log('Module 2 static analysis, DOM batching, SPA deduplication and resource rule checks passed');

// Module 2 — exercise the storefront button through the actual content observer.
const shop = await read('../XSS attack testing/shop.js');
const elements = new Map();
function element(id) {
  if (!elements.has(id)) elements.set(id,{value:''});
  return elements.get(id);
}
let sample;
vm.runInNewContext(shop,{document:{
  getElementById:element, querySelector:element, createElement:()=>({}),
  body:{append(node){sample=node;}}
}});
assert.equal(sample,undefined);
assert.equal(inspect(shop),null);
element('test').onclick();
Object.assign(script,sample,{hasAttribute:()=>false});
context.location.href = 'http://127.0.0.1:8080/';
mutate(); flush();
assert.equal(reports.at(-1).sink,'innerHTML');
assert.equal(reports.at(-1).type,'XSS_FINDING');
console.log('Module 2 storefront button detection passed');
