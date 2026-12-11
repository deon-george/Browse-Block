// Module 5 — coalesce layout changes and suppress repeated findings per frame.
(() => {
  const seen = new WeakMap();
  const watched = new Set();
  let pending = false;
  function schedule() {
    if (pending) return;
    pending = true;
    setTimeout(scan, 150);
  }
  const resize = new ResizeObserver(schedule);
  function scan() {
    pending = false;
    for (const frame of watched) {
      if (!frame.isConnected) {resize.unobserve(frame); watched.delete(frame);}
    }
    for (const frame of document.querySelectorAll('iframe')) {
      if (!watched.has(frame)) {watched.add(frame); resize.observe(frame);}
      const evidence = inspectClickjackingFrame(frame);
      if (!evidence) continue;
      const key = JSON.stringify(evidence);
      if (seen.get(frame) === key) continue;
      seen.set(frame, key);
      chrome.runtime.sendMessage({type:'CLICKJACKING_FINDING', evidence}).then(reply => {
        if (!reply?.stored && seen.get(frame) === key) seen.delete(frame);
      }).catch(() => {if (seen.get(frame) === key) seen.delete(frame);});
    }
  }
  new MutationObserver(schedule).observe(document,{subtree:true,childList:true,attributes:true,
    attributeFilter:['src','srcdoc','style','class','hidden','width','height']});
  addEventListener('scroll',schedule,true);
  addEventListener('resize',schedule);
  schedule();
})();
