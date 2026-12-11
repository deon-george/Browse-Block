// Module 2 — observe script elements in this document and explain suspicious flows.
(() => {
  const seen = new Set();
  let warning;
  let route = location.href;
  function updateRoute() {
    if (route !== location.href) {
      route = location.href;
      seen.clear();
    }
  }
  window.navigation?.addEventListener('currententrychange', updateRoute);
  function warn(reason) {
    if (warning?.open) return false;
    const dialog = document.createElement('dialog');
    dialog.setAttribute('data-browseblock-xss-warning', '');
    dialog.style.cssText = 'position:fixed;inset:0;margin:auto;width:min(420px,calc(100vw - 32px));max-height:calc(100vh - 32px);overflow:auto;border:3px solid #b00020;border-radius:10px;padding:18px;background:white;color:black;font:16px/1.5 system-ui;z-index:2147483647';
    const style = document.createElement('style');
    style.textContent = 'dialog[data-browseblock-xss-warning]::backdrop{background:rgba(0,0,0,.68);backdrop-filter:blur(3px)}';
    const title = document.createElement('strong');
    title.textContent = 'BrowseBlock · Malicious content detected';
    const details = document.createElement('p');
    details.textContent = 'Cross-site scripting: ' + reason + '. Malicious content കണ്ടെത്തി. ഈ സൈറ്റിൽ തുടരണമോ?';
    const dismiss = document.createElement('button');
    dismiss.textContent = 'Continue on this page';
    dismiss.onclick = () => dialog.close();
    const leave = document.createElement('button');
    leave.textContent = 'Leave page';
    leave.onclick = () => window.top.location.replace('https://www.google.com/');
    dialog.append(title, details, leave, dismiss);
    dialog.addEventListener('cancel', event => event.preventDefault());
    dialog.addEventListener('close', () => {dialog.remove();style.remove();}, {once: true});
    document.documentElement.append(style);
    document.documentElement.append(dialog);
    try { dialog.showModal(); warning = dialog; return dialog.open; }
    catch { dialog.remove(); style.remove(); return false; }
  }

  function check(script) {
    const type = script.type.trim().toLowerCase();
    if (type && !['module','text/javascript','application/javascript','text/ecmascript','application/ecmascript'].includes(type)) return;
    let finding;
    if (script.hasAttribute('src')) {
      // Flag an insecure external dependency separately from a confirmed block.
      let resource;
      try { resource = new URL(script.src); } catch { return; }
      if (location.protocol !== 'https:' || resource.protocol !== 'http:' ||
          resource.hostname === location.hostname) return;
      finding = {source:'insecure external URL', sink:'script.src'};
    } else {
      finding = browseBlockInspectScript(script.textContent, type === 'module');
    }
    if (!finding) return;
    updateRoute();
    const key = finding.source + '/' + finding.sink;
    if (seen.has(key)) return;
    seen.add(key);
    const shown = finding.sink !== 'script.src' && warn(finding.source + ' flows into ' + finding.sink);
    chrome.runtime.sendMessage({type: 'XSS_FINDING', ...finding, shown}).then(reply => { if (!reply?.stored) seen.delete(key); }, () => seen.delete(key));
  }
  const pending = new Set();
  let timer;
  function queue(script) {
    pending.add(script);
    timer ??= setTimeout(() => {
      timer = undefined;
      for (const item of pending) check(item);
      pending.clear();
    }, 40);
  }
  function scan(node) {
    if (node.nodeType !== Node.ELEMENT_NODE) return;
    if (node.localName === 'script') queue(node);
    else node.querySelectorAll('script').forEach(queue);
  }
  new MutationObserver(records => {
    for (const record of records) {
      const target = record.target.parentElement;
      if (record.target.localName === 'script') queue(record.target);
      else if (target?.localName === 'script') queue(target);
      for (const node of record.addedNodes) scan(node);
    }
  }).observe(document, {childList:true, subtree:true, characterData:true, attributes:true, attributeFilter:['src','type']});
  document.querySelectorAll('script').forEach(queue);
})();
