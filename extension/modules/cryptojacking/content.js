// Module 6 — emit categorical signals once per document and correlation window.
(() => {
  const last = new Map();
  function signal(kind) {
    const now = performance.now();
    if (now - (last.get(kind) ?? -Infinity) < 60000) return;
    last.set(kind,now);
    chrome.runtime.sendMessage({type:'MINING_SIGNAL',kind}).catch(()=>last.delete(kind));
  }
  function inspect(script) {
    if (script.src || script.textContent.length > 32768 ||
        !['','module','text/javascript','application/javascript'].includes(script.type.trim().toLowerCase())) return;
    if (/\bnew\s+CoinHive\s*\.\s*(Anonymous|User)\s*\(/.test(script.textContent)) signal('inline');
  }
  function scan(node) {
    if (node.nodeType !== 1) return;
    if (node.localName === 'script') inspect(node);
    else node.querySelectorAll('script').forEach(inspect);
  }
  new MutationObserver(records=>{
    for (const record of records) {
      if (record.target.localName === 'script') inspect(record.target);
      record.addedNodes.forEach(scan);
    }
  }).observe(document,{childList:true,subtree:true});
  document.querySelectorAll('script').forEach(inspect);
  new PerformanceObserver(list=>{
    for (const entry of list.getEntries()) {
      if (['worker','sharedworker'].includes(entry.initiatorType)) signal('worker');
      if (/\.wasm$/i.test(new URL(entry.name,document.baseURI).pathname) ||
          entry.contentType === 'application/wasm') signal('wasm');
    }
  }).observe({type:'resource',buffered:true});
})();
