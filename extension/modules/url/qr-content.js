// Module 1 — decode visible, readable website images locally, one at a time.
(() => {
  const pending = new Set(), visible = new WeakSet(), processed = new WeakMap(), reported = new Set();
  let busy = false, decoder, mount, unavailable = false;
  async function getDecoder() {
    if (decoder || unavailable) return decoder;
    const loaded = await chrome.runtime.sendMessage({type:'LOAD_QR_DECODER'});
    if (!loaded?.ok || typeof Html5Qrcode !== 'function') {
      unavailable = true;
      return;
    }
    mount = document.createElement('div');
    mount.id = 'bb-qr-' + crypto.randomUUID();
    mount.hidden = true;
    document.documentElement.append(mount);
    decoder = new Html5Qrcode(mount.id, {formatsToSupport:[Html5QrcodeSupportedFormats.QR_CODE],verbose:false});
    return decoder;
  }
  async function inspect(element) {
    if (!visible.has(element) || !element.isConnected || mount?.contains(element)) return;
    const image = element.localName === 'img';
    const width = image ? element.naturalWidth : element.width;
    const height = image ? element.naturalHeight : element.height;
    if (Math.min(width,height) < 32 || width * height > 16000000) return;
    const key = image ? element.currentSrc : width + 'x' + height;
    if (processed.get(element) === key) return;
    processed.set(element,key);
    const canvas = document.createElement('canvas');
    const scale = Math.min(1,1024/Math.max(width,height));
    canvas.width = Math.max(1,Math.round(width*scale));
    canvas.height = Math.max(1,Math.round(height*scale));
    canvas.getContext('2d').drawImage(element,0,0,canvas.width,canvas.height);
    const blob = await new Promise(resolve=>canvas.toBlob(resolve,'image/png'));
    if (!blob) return;
    const reader = await getDecoder();
    if (!reader) return;
    const text = (await reader.scanFile(new File([blob],'qr.png',{type:'image/png'}),false)).trim();
    if (text.length > 8192 || !/^https?:\/\//i.test(text) || !element.isConnected ||
        image && element.currentSrc !== key || reported.has(text)) return;
    new URL(text);
    const result = await chrome.runtime.sendMessage({type:'SCAN_QR_URL',url:text});
    if (result?.ok) reported.add(text);
  }
  async function drain() {
    if (busy) return;
    busy = true;
    while (pending.size && !unavailable) {
      const element = pending.values().next().value;
      pending.delete(element);
      try {await inspect(element);} catch { /* Unreadable pixels or no decodable QR. */ }
      await new Promise(resolve=>setTimeout(resolve,30));
    }
    pending.clear();
    busy = false;
  }
  function queue(el) {
    if (visible.has(el) && !unavailable) {pending.add(el); void drain();}
  }
  const observer = new IntersectionObserver(entries=>{
    for (const entry of entries) {
      if (entry.isIntersecting) {visible.add(entry.target); queue(entry.target);}
      else {visible.delete(entry.target); pending.delete(entry.target);}
    }
  });
  function observe(node) {
    if (node.nodeType !== 1 || mount?.contains(node)) return;
    if (node.matches('img,canvas')) observer.observe(node);
    node.querySelectorAll('img,canvas').forEach(el=>observer.observe(el));
  }
  const mutations = new MutationObserver(records=>{
    for (const record of records) {
      if (record.type === 'attributes') {processed.delete(record.target);queue(record.target);}
      else {
        record.addedNodes.forEach(observe);
        record.removedNodes.forEach(node=>{
          if (node.nodeType !== 1 || node.isConnected) return;
          if (node.matches('img,canvas')) observer.unobserve(node);
          node.querySelectorAll('img,canvas').forEach(el=>observer.unobserve(el));
        });
      }
    }
  });
  mutations.observe(document,{subtree:true,childList:true,attributes:true,attributeFilter:['src','srcset','width','height']});
  document.addEventListener('load',e=>{if(e.target.localName==='img') queue(e.target);},true);
  observe(document.documentElement);
})();
