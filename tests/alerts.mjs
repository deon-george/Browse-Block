// Shared by Modules 2–9 — top-right notification, action updates and input validation.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';

class Element {
  constructor(tag) {this.tag=tag;this.children=[];this.style={};this.listeners={};this.isConnected=false;}
  setAttribute(name,value) {this[name]=value;}
  addEventListener(name,callback) {this.listeners[name]=callback;}
  append(...items) {this.children.push(...items);for(const item of items)item.isConnected=true;}
  attachShadow() {return this.shadow=new Element('shadow');}
  showModal() {this.open=true;}
  close() {this.open=false;}
  preventDefault() {}
  remove() {this.isConnected=false;}
}
const root=new Element('html');
let listener, registrations=0;
const document={documentElement:root,createElement:tag=>new Element(tag)};
const requests=[];
const context=vm.createContext({document,Object,Set,Map,clearTimeout:()=>{},setTimeout:()=>1,
  chrome:{runtime:{id:'browseblock',sendMessage:async message=>requests.push(message.type),
    onMessage:{addListener:callback=>{listener=callback;registrations++;}}}}});
const source=await readFile(new URL('../extension/alert-content.js',import.meta.url),'utf8');
const manifest=JSON.parse(await readFile(new URL('../extension/manifest.json',import.meta.url),'utf8'));
assert.equal(manifest.content_scripts[0].js[0],'alert-content.js');
assert.notEqual(manifest.content_scripts[0].all_frames,true);
assert.ok(manifest.permissions.includes('scripting'));
vm.runInContext(source,context);
vm.runInContext(source,context);
assert.equal(registrations,1);
const send=(moduleId,outcome,sender={id:'browseblock'})=>listener({type:'BB_THREAT_ALERT',moduleId,outcome},sender);
send(3,'Detected',{id:'other-extension'});
send(10,'Detected');
send(3,'value from a page');
assert.equal(root.children.length,0);
send(3,'Detected');
const host=root.children[0];
assert.ok(host.style.cssText.includes('top:16px;right:16px'));
const stack=host.shadow.children[1];
assert.equal(stack.children.length,1);
const card=stack.children[0];
assert.equal(card.children[0].textContent,'BrowseBlock · Malicious content');
assert.equal(card.children[1].textContent,'Credential harvesting');
assert.equal(card.children[2].textContent,'Tracked action: Detected');
const overlay=host.shadow.children[2];
assert.equal(overlay.open,true);
assert.equal(overlay.children[0].textContent,'Malicious content detected');
assert.match(overlay.children[1].textContent,/തുടരണമോ/);
assert.equal(overlay.children[2].children[0].textContent,'സൈറ്റ് വിടുക');
assert.equal(overlay.children[2].children[1].textContent,'തുടരുക');
send(3,'Detected');
assert.equal(host.shadow.children.length,3);
overlay.children[2].children[1].listeners.click();
assert.equal(overlay.open,false);
send(3,'Detected');
assert.equal(host.shadow.children.length,3);
send(3,'Warning shown');
assert.equal(stack.children.length,1);
assert.equal(card.children[2].textContent,'Tracked action: Warning shown');
send(7,'Blocked');
assert.equal(stack.children[1].children[1].textContent,'Malicious download');
host.shadow.children[3].children[2].children[0].listeners.click();
assert.deepEqual(requests,['BB_LEAVE_WARNING']);
host.shadow.children[3].close(); // The real document is left after Chrome navigates back.
// Module 1 — a URL classifier high-threat verdict appears on the opened website.
send(1,'Detected');
assert.equal(stack.children[2].children[1].textContent,'Suspicious website');
assert.equal(host.shadow.children[4].open,true);
host.shadow.children[4].children[2].children[1].listeners.click();
// Module 4 — do not repeat the Module 1 modal on this document.
const beforeRedirect = host.shadow.children.length;
send(4,"Detected");
assert.equal(host.shadow.children.length,beforeRedirect);
assert.equal(stack.children[3].children[1].textContent,'Malicious redirect');
card.children[3].listeners.click();
assert.equal(card.isConnected,false);
console.log('Top-right module alerts passed');
