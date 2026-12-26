// Module 5 and Module 6 — exercise both shops with simulated DOM and layout.
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFile} from 'node:fs/promises';
const read = path => readFile(new URL('../'+path,import.meta.url),'utf8');
for (const name of ['Clickjacking','Cryptojacking']) {
  const root = name+' attack testing/';
  const html = await read(root+'index.html');
  const elements = new Map();
  const nodes = [];
  function element(id) {
    if (!elements.has(id)) elements.set(id,{value:'',append:node=>nodes.push(node)});
    return elements.get(id);
  }
  const document = {
    getElementById:element,querySelector:element,body:element('body'),
    querySelectorAll:tag=>nodes.filter(node=>node.localName===tag),
    createElement:localName=>({localName,type:'',setAttribute(k,v){this[k]=v;},
      getAttribute(k){return this[k];},hasAttribute(k){return k in this;}})
  };
  vm.runInNewContext(await read(root+'shop.js'),{document});
  assert.equal(nodes.length,0);
  element('test').onclick();
  assert.equal(nodes.length,1);
  const [node] = nodes;
  if (name==='Clickjacking') {
    // Module 5 — the frame covers only the mock coupon.
    assert.match(html,/id="target"><button type="button">Demo coupon/);
    assert.equal(node.sandbox,'');
    assert.equal(node.srcdoc,'<!doctype html><title>Blank</title>');
    const css = await read(root+'shop.css');
    const rules = css.match(/#target iframe\{([^}]+)\}/)[1];
    node.style = {visibility:'visible',pointerEvents:'auto',...Object.fromEntries(
      rules.replace('z-index','zIndex').split(';').map(rule=>rule.split(':')))};
    node.getBoundingClientRect=()=>({left:0,top:0,right:200,bottom:40,width:200,height:40});
    const button = {closest(){return this;},contains:()=>false,style:{opacity:'1'}};
    document.elementsFromPoint=()=>[node,button];
    const context = vm.createContext({document,innerWidth:400,innerHeight:400,getComputedStyle:e=>e.style});
    vm.runInContext(await read('extension/modules/clickjacking/detector.js'),context);
    const evidence = context.inspectClickjackingFrame(node);
    assert.equal(evidence.layout,'Nearly transparent');
    assert.equal(evidence.overlap,true);
  } else {
    // Module 6 — confirm both automatic and popup signals.
    assert.match(node.textContent,/^\/\*[^*]*\*\/$/);
    const signals=[];
    class Observer {observe(){}}
    const context=vm.createContext({document,performance,MutationObserver:Observer,PerformanceObserver:Observer,
      chrome:{runtime:{sendMessage:async msg=>signals.push(msg.kind)}}});
    vm.runInContext(await read('extension/modules/cryptojacking/content.js'),context);
    assert.deepEqual(signals,['inline']);
    assert.equal(context.bbMining({}),1);
  }
  console.log(name+' storefront passed');
}
