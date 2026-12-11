// Module 5 — synthetic geometry and hit-test results, without embedding external sites.
import assert from 'node:assert/strict';
import '../extension/modules/clickjacking/detector.js';
globalThis.innerWidth = globalThis.innerHeight = 100;
const style = {opacity:'0.05', visibility:'visible',position:'absolute',zIndex:'2',pointerEvents:'auto'};
globalThis.getComputedStyle = node => node.style;
const frame = {style,getBoundingClientRect:()=>({left:0,right:80,top:0,bottom:80,width:80,height:80}),
  getAttribute:()=>'/frame?private',hasAttribute:()=>false};
const control = {style:{opacity:'1'},closest(){return this;},contains:()=>false};
globalThis.document = {baseURI:'https://unit.test/',elementsFromPoint:()=>[frame,control]};
const inspect = () => globalThis.inspectClickjackingFrame(frame);
assert.equal(inspect().overlap,true);
assert.equal(inspect().destinationHost,'unit.test');
document.elementsFromPoint = () => [control,frame];
assert.equal(inspect().overlap,false);
style.opacity='1';
assert.equal(inspect(),undefined);
style.opacity='0';
style.pointerEvents='none';
assert.equal(inspect(),undefined);
style.pointerEvents='auto';
frame.getBoundingClientRect=()=>({left:0,right:0,top:0,bottom:0});
assert.equal(inspect(),undefined);
console.log('Module 5 layout checks passed');
