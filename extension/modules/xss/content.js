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
    dialog.className = 'bb-crimson-mist';
    dialog.setAttribute('data-browseblock-xss-warning', '');
    dialog.style.cssText = 'box-sizing:border-box;position:fixed;inset:0;margin:auto;width:min(440px,calc(100vw - 32px));max-height:calc(100vh - 32px);overflow:auto;border:1px solid #e7dfe2;border-top:4px solid #b50022;border-radius:16px;padding:24px;background-color:white;color:#242025;font:16px/1.5 system-ui;box-shadow:0 16px 48px #0008;z-index:2147483647';
    const style = document.createElement('style');
    style.textContent = 'dialog[data-browseblock-xss-warning]::backdrop{background:rgba(0,0,0,.68);backdrop-filter:blur(3px)}';
    const title = document.createElement('strong');
    title.textContent = 'BrowseBlock · Malicious content detected';
    const details = document.createElement('p');
    details.textContent = 'Cross-site scripting: ' + reason + '. Malicious content കണ്ടെത്തി. ഈ സൈറ്റിൽ തുടരണമോ?';
    const dismiss = document.createElement('button');
    dismiss.className = 'bb-warning-action';
    dismiss.textContent = 'Continue on this page';
    dismiss.onclick = () => dialog.close();
    const leave = document.createElement('button');
    leave.className = 'bb-warning-action';
    leave.textContent = 'Leave page';
    leave.style.cssText = 'font:inherit;font-weight:650;padding:8px 12px;margin:4px 8px 4px 0;border:1px solid #b50022;border-radius:8px;cursor:pointer;background:#b50022;color:white';
    dismiss.style.cssText = 'font:inherit;padding:8px 12px;margin:4px 0;border:1px solid #bcb0b6;border-radius:8px;cursor:pointer;background:white;color:#242025';
    leave.onclick = () => {
      void chrome.runtime.sendMessage({type: 'BB_LEAVE_WARNING'}).catch(() => {});
    };
    dialog.append(title, details, leave, dismiss);
    dialog.addEventListener('cancel', event => event.preventDefault());
    dialog.addEventListener('close', () => {dialog.remove();style.remove();}, {once: true});
    document.documentElement.append(style);
    document.documentElement.append(dialog);
    try { dialog.showModal(); warning = dialog; return dialog.open; }
    catch { dialog.remove(); style.remove(); return false; }
  }

  function check(script, manual = false) {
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
    if (manual) return finding.sink === 'script.src' ? 1 : 2;
    updateRoute();
    const key = finding.source + '/' + finding.sink;
    if (seen.has(key)) return;
    seen.add(key);
    const shown = finding.sink !== 'script.src' && warn(finding.source + ' flows into ' + finding.sink);
    chrome.runtime.sendMessage({type: 'XSS_FINDING', ...finding, shown}).then(reply => { if (!reply?.stored) seen.delete(key); }, () => seen.delete(key));
  }
  globalThis.bbXss = () => {
    let level = 0;
    for (const script of document.querySelectorAll('script')) {
      level = Math.max(level, check(script,true) || 0);
      if (level === 2) break;
    }
    return level;
  };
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
