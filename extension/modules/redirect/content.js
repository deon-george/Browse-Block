// Module 4 — observe refresh declarations and trusted interaction, never page values.
(() => {
  async function send(data) {
    try {
      await chrome.runtime.sendMessage({type:'BB_REDIRECT_HINT', ...data});
    } catch {
      // An open tab can retain this listener after the extension reloads.
    }
  }
  let last = 0;
  for (const name of ['click','keydown']) addEventListener(name, e => {
    if (e.isTrusted && Date.now()-last > 500) {
      last = Date.now();
      send({interaction:true});
    }
  }, true);
  function inspect(meta) {
    if (meta.localName !== 'meta' || meta.namespaceURI !== 'http://www.w3.org/1999/xhtml') return;
    if (meta.httpEquiv?.toLowerCase() !== 'refresh') return;
    const match = meta.content.match(/^\s*\d+(?:\.\d+)?\s*;\s*(?:url\s*=\s*)?(.+)$/i);
    if (!match) return;
    try {
      const url = new URL(match[1].trim().replace(/^['"]|['"]$/g,''), document.baseURI);
      if (/^https?:$/.test(url.protocol)) send({destination:url.hostname});
    } catch {}
  }
  new MutationObserver(records => {
    for (const r of records) {
      if (r.type === 'attributes') inspect(r.target);
      for (const node of r.addedNodes) {
        if (node.nodeType !== 1) continue;
        inspect(node);
        node.querySelectorAll('meta[http-equiv]').forEach(inspect);
      }
    }
  }).observe(document,{subtree:true,childList:true,attributes:true,attributeFilter:['http-equiv','content']});
  document.querySelectorAll('meta[http-equiv]').forEach(inspect);
})();
