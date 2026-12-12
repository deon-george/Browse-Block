// Shared by Modules 1–9 — top-right in-page notification for validated threats.
(() => {
  if (globalThis.browseBlockAlertInstalled) return;
  globalThis.browseBlockAlertInstalled = true;
  const names = Object.freeze({
    1:'Suspicious website', 2:'Cross-site scripting', 3:'Credential harvesting', 4:'Malicious redirect',
    5:'Clickjacking', 6:'Cryptojacking', 7:'Malicious download',
    8:'Email phishing', 9:'Notification scam'
  });
  const actions = new Set(['QR detected','Detected', 'Action changed', 'Warning shown', 'Blocked',
    'Prevented', 'Submitted anyway']);
  const cards = new Map();
  let host, stack, shadow, overlay;
  const prompted = new Set();

  function mount() {
    if (host?.isConnected) return;
    for (const card of cards.values()) clearTimeout(card.timer);
    cards.clear();
    overlay = undefined;
    host = document.createElement('div');
    host.setAttribute('data-browseblock-alert', '');
    host.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483647;pointer-events:none;max-width:calc(100vw - 32px)';
    shadow = host.attachShadow({mode:'open'});
    const style = document.createElement('style');
    style.textContent = ':host{display:block}*{box-sizing:border-box}.stack{display:grid;gap:10px;width:min(360px,calc(100vw - 32px));font:14px/1.45 system-ui,sans-serif;color:#111}.card{pointer-events:auto;background:#fff;border:2px solid #b00020;border-left:6px solid #b00020;border-radius:10px;padding:12px 36px 12px 14px;box-shadow:0 8px 24px #0005;position:relative}.title{font-weight:750;color:#b00020}.module{font-weight:650;margin-top:4px}.action{margin-top:4px}.close{position:absolute;right:8px;top:7px;border:0;background:transparent;color:#111;font:22px system-ui;cursor:pointer;line-height:1}.freeze{pointer-events:auto;position:fixed;inset:0;margin:auto;width:min(480px,calc(100vw - 32px));max-height:calc(100vh - 32px);overflow:auto;padding:24px;border:1px solid #e7dfe2;border-top:4px solid #b50022;border-radius:16px;background:white;color:#242025;font:16px/1.5 system-ui,sans-serif;box-shadow:0 16px 48px #0008}.freeze::backdrop{background:rgba(0,0,0,.68);backdrop-filter:blur(3px)}.freeze h2{margin:0;color:#b00020;font-size:1.3em}.freeze p{margin:14px 0 22px}.choices{display:flex;flex-wrap:wrap;gap:10px}.choices button{padding:10px 14px;border:1px solid #b50022;border-radius:8px;background:#b50022;color:white;font:inherit;font-weight:650;cursor:pointer}.choices button:last-child{border-color:#bcb0b6;background:white;color:#242025;font-weight:400}.choices button:focus-visible{outline:3px solid black;outline-offset:2px}';
    // The alert's shadow root needs its own copy of the decorative surface.
    style.textContent += `
      .card,.freeze {
        --bb-mist-tile: 480px;
        background-image:
          radial-gradient(ellipse 18% 64% at 36% 33%, #ad174027, transparent 100%),
          radial-gradient(ellipse 14% 52% at 55% 66%, #e34b6f22, transparent 100%);
        background-size: var(--bb-mist-tile) 100%;
        background-repeat: repeat-x;
        background-position: 0 center;
        animation: bb-crimson-mist-drift 19s linear infinite;
      }
      @keyframes bb-crimson-mist-drift {
        from { background-position-x: 0; }
        to { background-position-x: var(--bb-mist-tile); }
      }
      @media (prefers-reduced-motion: reduce) { .card,.freeze { animation: none; } }
      .bb-warning-action:focus-visible { outline: 2px solid #a00024; outline-offset: 3px; }
      @media (prefers-reduced-motion: no-preference) {
        .bb-warning-action { transition: transform 160ms ease-out, box-shadow 160ms ease-out; }
        @media (hover: hover) {
          .bb-warning-action:hover:not(:disabled) {
            transform: translateY(-2px);
            box-shadow: 0 5px 12px #8a18383b;
          }
        }
        .bb-warning-action:active:not(:disabled) { transform: scale(.97); box-shadow: none; }
      }
    `;
    stack = document.createElement('div');
    stack.className = 'stack';
    shadow.append(style, stack);
    document.documentElement.append(host);
  }

  function freeze(moduleId, outcome) {
    // Module 1 and Module 4 share a decision when both flag the same document.
    const phishingRedirect = outcome === 'Detected' && (moduleId === 1 || moduleId === 4);
    const prompt = phishingRedirect ? '1/4:Detected' : moduleId + ':' + outcome;
    // Repeated findings for the same module and action must not reopen the decision.
    if (!['QR detected','Detected','Action changed','Blocked','Prevented'].includes(outcome) ||
        prompted.has(prompt) || overlay?.open) return;
    const dialog = document.createElement('dialog');
    dialog.className = 'freeze';
    dialog.setAttribute('aria-label', 'BrowseBlock malicious content warning');
    const title = document.createElement('h2');
    title.textContent = 'Malicious content detected';
    const details = document.createElement('p');
    details.textContent = (outcome === 'QR detected' ? 'സംശയകരമായ URL ഉള്ള QR കോഡ്' : names[moduleId]) + ' കണ്ടെത്തി. ഈ സൈറ്റിൽ തുടരണമോ?';
    const choices = document.createElement('div');
    choices.className = 'choices';
    const leave = document.createElement('button');
    leave.className = 'bb-warning-action';
    leave.type = 'button';
    leave.textContent = 'സൈറ്റ് വിടുക';
    const proceed = document.createElement('button');
    proceed.className = 'bb-warning-action';
    proceed.type = 'button';
    proceed.textContent = 'തുടരുക';
    choices.append(leave, proceed);
    dialog.append(title, details, choices);
    shadow.append(dialog);
    try { dialog.showModal(); overlay = dialog; prompted.add(prompt); }
    catch { dialog.remove(); return; }
    const close = () => {dialog.close();dialog.remove();overlay = undefined;};
    leave.addEventListener('click', () => {
      void chrome.runtime.sendMessage({type: 'BB_LEAVE_WARNING'}).catch(() => {});
    });
    proceed.addEventListener('click', close);
    dialog.addEventListener('cancel', event => event.preventDefault());
  }

  function show(moduleId, outcome) {
    if (!Object.hasOwn(names, moduleId) || !actions.has(outcome)) return;
    if (!document.documentElement) {
      document.addEventListener('DOMContentLoaded', () => show(moduleId, outcome), {once:true});
      return;
    }
    mount();
    if (outcome === 'Warning shown' && overlay?.open) {
      overlay.close(); overlay.remove(); overlay = undefined;
    }
    freeze(moduleId, outcome);
    let current = cards.get(moduleId);
    if (!current) {
      const card = document.createElement('div');
      card.className = 'card';
      card.setAttribute('role','alert');
      const title = document.createElement('div');
      title.className = 'title';
      title.textContent = 'BrowseBlock · Malicious content';
      const moduleName = document.createElement('div');
      moduleName.className = 'module';
      moduleName.textContent = names[moduleId];
      const action = document.createElement('div');
      action.className = 'action';
      const close = document.createElement('button');
      close.className = 'close bb-warning-action';
      close.type = 'button';
      close.setAttribute('aria-label','Dismiss BrowseBlock alert');
      close.textContent = '×';
      card.append(title, moduleName, action, close);
      current = {card, action, close};
      cards.set(moduleId, current);
      close.addEventListener('click', () => {
        clearTimeout(current.timer);
        card.remove();
        cards.delete(moduleId);
      });
      stack.append(card);
    }
    current.card.children[1].textContent = outcome === 'QR detected' ? 'QR code points to a suspicious website' : names[moduleId];
    current.action.textContent = 'Tracked action: ' + outcome;
    clearTimeout(current.timer);
    current.timer = setTimeout(() => {
      current.card.remove();
      cards.delete(moduleId);
    }, 10000);
  }

  chrome.runtime.onMessage.addListener((message, sender) => {
    if (sender.id !== chrome.runtime.id || message?.type !== 'BB_THREAT_ALERT') return;
    show(message.moduleId, message.outcome);
  });
})();
