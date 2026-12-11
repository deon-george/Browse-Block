// Module 5 — inspect the embedding document's visible layout.
globalThis.inspectClickjackingFrame = function (frame) {
  const rect = frame.getBoundingClientRect();
  const left = Math.max(0, rect.left), right = Math.min(innerWidth, rect.right);
  const top = Math.max(0, rect.top), bottom = Math.min(innerHeight, rect.bottom);
  const style = getComputedStyle(frame);
  if (right <= left || bottom <= top || style.visibility !== 'visible' || style.pointerEvents === 'none') return;
  let opacity = 1;
  for (let element = frame; element; element = element.parentElement) {
    opacity *= Number(getComputedStyle(element).opacity);
  }
  if (opacity > 0.35) return;
  const controls = 'button,a[href],input,select,textarea,[role="button"]';
  let overlap = false;
  for (const x of [0.2, 0.5, 0.8]) {
    for (const y of [0.2, 0.5, 0.8]) {
      const stack = document.elementsFromPoint(left + (right-left)*x, top + (bottom-top)*y);
      if (stack[0] !== frame) continue;
      overlap = stack.slice(1).some(el => {
        const control = el.closest(controls);
        if (!control || control.contains(frame) || control.disabled) return false;
        for (let parent = control; parent; parent = parent.parentElement) {
          if (Number(getComputedStyle(parent).opacity) === 0) return false;
        }
        return true;
      });
      if (overlap) break;
    }
    if (overlap) break;
  }
  const positioned = ['absolute','fixed','sticky'].includes(style.position);
  const elevated = Number(style.zIndex) > 0;
  if (!overlap && !(positioned && elevated)) return;
  let destinationHost = '';
  try {
    const url = new URL(frame.getAttribute('src') || 'about:blank', document.baseURI);
    if (!frame.hasAttribute('srcdoc') && ['http:', 'https:'].includes(url.protocol)) destinationHost = url.hostname;
  } catch {}
  return {destinationHost, layout:opacity <= 0.1 ? 'Nearly transparent' : 'Low opacity',
    size:rect.width < 24 || rect.height < 24 ? 'Small' : 'Regular', positioned, elevated, overlap};
};
