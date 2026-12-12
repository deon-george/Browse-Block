// Module 3 — observe credential forms and interrupt suspicious native submissions.
(() => {
  const detector = globalThis.browseBlockCredentialDetector;
  const changes = new WeakMap(), lastObservation = new WeakMap(), overrides = new WeakMap();
  const reputation = new Map();
  const seenSubmissions = new WeakSet();
  const roots = new WeakSet();
  let popup = false;
  try { popup = Boolean(window.opener); } catch { /* Cross-origin opener. */ }

  const tell = (result, outcome) => {
    const {evidence, verdict} = result;
    // Never send form fields, values, page text, URLs, or arbitrary DOM attributes.
    chrome.runtime.sendMessage({type: 'CREDENTIAL_FINDING', verdict, outcome, evidence}).catch(() => {});
  };
  function inspect(form, submitter) {
    const controls = [...form.elements];
    const password = controls.some(el => el.localName === 'input' && el.type === 'password');
    const otpField = controls.some(el => el.localName === 'input' &&
      (el.autocomplete === 'one-time-code' || /^(otp|one.?time.?code|verification.?code)$/i.test(el.name)));
    const username = controls.some(el => el.localName === 'input' && (el.type === 'email' ||
      /^(username|email)$/.test(el.autocomplete) || /^(username|user|email|login)$/i.test(el.name)));
    if (!password && !username && !otpField) return null;
    const rawAction = submitter?.getAttribute('formaction') ?? form.getAttribute('action') ?? location.href;
    let destination;
    try { destination = new URL(rawAction || location.href, document.baseURI); }
    catch { destination = null; }
    const action = destination?.origin || 'invalid';
    const label = [document.title, form.getAttribute('aria-label'),
      ...[...form.querySelectorAll('img[alt]')].slice(0, 3).map(img => img.getAttribute('alt'))].join(' ');
    const brand = detector.brandFrom(label)?.id || null;
    const requestedMethod = (submitter?.getAttribute('formmethod') || form.getAttribute('method') || 'get').toLowerCase();
    const method = ['post','dialog'].includes(requestedMethod) ? requestedMethod : 'get';
    if (method === 'dialog') return null;
    const explicitSubmission = form.hasAttribute('method') || form.hasAttribute('action') ||
      Boolean(submitter?.hasAttribute('formaction') || submitter?.hasAttribute('formmethod'));
    const meta = {pageHost: location.hostname.toLowerCase(), pageProtocol: location.protocol,
      destinationHost: detector.host(action), destinationProtocol: destination?.protocol || '',
      password, otpField, username, loginButton: Boolean(form.querySelector('button[type=submit],input[type=submit],button:not([type])')),
      modal: Boolean(form.closest('dialog,[role=dialog],[aria-modal=true]')), popup,
      actionChanged: (changes.get(form) || 0) > 0, brand, method, explicitSubmission};
    meta.knownPhishing = reputation.get(meta.pageHost + '|' + meta.destinationHost)?.known === true;
    const result = detector.assess(meta);
    return {...result, signature: JSON.stringify([action, method, brand, changes.get(form) || 0,
      result.verdict, result.evidence.knownPhishing])};
  }

  function recordObservation(form, result) {
    if (result?.verdict === 'High Threat' && lastObservation.get(form) !== result.signature) {
      lastObservation.set(form, result.signature);
      tell(result, result.evidence.actionChanged ? 'Action changed' : 'Detected');
    }
  }

  function lookup(form, result) {
    const {pageHost, destinationHost} = result.evidence;
    const key = pageHost + '|' + destinationHost;
    let state = reputation.get(key);
    if (state) {
      if (!state.ready) state.forms.add(form);
      return state;
    }
    state = {ready:false, known:false, forms:new Set([form])};
    reputation.set(key, state);
    let timeout;
    const pending = chrome.runtime.sendMessage({type:'CREDENTIAL_REPUTATION', pageHost, destinationHost})
      .catch(() => ({ready:false}));
    state.promise = Promise.race([pending, new Promise(resolve => {
      timeout = setTimeout(() => resolve({ready:false}), 2500);
    })]).then(reply => {
      clearTimeout(timeout);
      state.known = reply?.ready === true && reply.known === true;
      state.available = reply?.ready === true;
      state.ready = true;
      for (const candidate of state.forms) {
        if (candidate.isConnected !== false) recordObservation(candidate, inspect(candidate));
      }
      state.forms.clear();
    });
    return state;
  }

  function warning(form, submitter, result) {
    const dialog = document.createElement('dialog');
    dialog.className = 'bb-crimson-mist';
    dialog.setAttribute('aria-label', 'BrowseBlock credential warning');
    dialog.setAttribute('data-browseblock-credential-warning', '');
    dialog.style.cssText = 'box-sizing:border-box;position:fixed;inset:0;margin:auto;width:min(500px,calc(100vw - 32px));max-height:calc(100vh - 32px);overflow:auto;border:1px solid #e7dfe2;border-top:4px solid #b50022;border-radius:16px;padding:24px;background-color:white;color:#242025;font:16px/1.5 system-ui;box-shadow:0 16px 48px #0008;z-index:2147483647';
    const style = document.createElement('style');
    style.textContent = 'dialog[data-browseblock-credential-warning]::backdrop{background:rgba(0,0,0,.68);backdrop-filter:blur(3px)}';
    const title = document.createElement('h2');
    title.textContent = 'BrowseBlock · Malicious content detected';
    const explanation = document.createElement('p');
    const e = result.evidence;
    explanation.textContent = `Malicious content കണ്ടെത്തി. ഈ സൈറ്റിൽ തുടരണമോ? This page (${e.pageHost}) may send your login details to ${e.destinationHost || 'an unsupported destination'}. ${e.brandMismatch ? 'The displayed brand does not match this page’s domain. ' : ''}Review the address before continuing.`;
    const leave = document.createElement('button');
    leave.className = 'bb-warning-action';
    leave.textContent = 'Leave page';
    const proceed = document.createElement('button');
    proceed.className = 'bb-warning-action';
    proceed.textContent = 'Submit anyway';
    leave.style.cssText = 'font:inherit;font-weight:650;padding:8px 12px;margin:4px 8px 4px 0;border:1px solid #b50022;border-radius:8px;cursor:pointer;background:#b50022;color:white';
    proceed.style.cssText = 'font:inherit;padding:8px 12px;margin:4px 0;border:1px solid #bcb0b6;border-radius:8px;cursor:pointer;background:white;color:#242025';
    dialog.append(title, explanation, leave, proceed);
    document.documentElement.append(style);
    document.documentElement.append(dialog);
    try { dialog.showModal(); } catch { dialog.remove(); style.remove(); tell(result, 'Warning unavailable'); return; }
    tell(result, 'Warning shown');
    const close = () => {dialog.close();dialog.remove();style.remove();};
    leave.addEventListener('click', () => {
      tell(result, 'Left page');
      void chrome.runtime.sendMessage({type: 'BB_LEAVE_WARNING'}).catch(() => {});
    });
    proceed.addEventListener('click', () => {
      close();
      const current = inspect(form, submitter);
      if (!current || current.signature !== result.signature) {
        if (current?.verdict === 'High Threat') warning(form, submitter, current);
        else tell(result, 'Destination changed');
        return;
      }
      overrides.set(form, current.signature);
      tell(result, 'Submitted anyway');
      try { form.requestSubmit(submitter?.isConnected ? submitter : undefined); }
      catch { overrides.delete(form); tell(result, 'Resubmission failed'); }
    });
    dialog.addEventListener('cancel', event => event.preventDefault());
    dialog.addEventListener('close', () => {dialog.remove();style.remove();}, {once:true});
  }

  function submit(event) {
    if (seenSubmissions.has(event)) return;
    seenSubmissions.add(event);
    const form = event.target;
    if (form?.localName !== 'form') return;
    const result = inspect(form, event.submitter);
    if (!result) return;
    const state = lookup(form, result);
    if (!state.ready) {
      event.preventDefault();
      event.stopImmediatePropagation();
      const submitter = event.submitter;
      void state.promise.then(() => {
        if (form.isConnected === false) return;
        try { form.requestSubmit(submitter?.isConnected ? submitter : undefined); }
        catch { /* A removed form cannot be resubmitted. */ }
      });
      return;
    }
    if (result.verdict === 'No finding') return;
    if (overrides.get(form) === result.signature) {overrides.delete(form);return;}
    if (result.verdict === 'High Threat') {
      event.preventDefault();
      event.stopImmediatePropagation();
      warning(form, event.submitter, result);
    } else tell(result, 'Submitted without warning');
  }

  function scan(root) {
    if (roots.has(root)) return;
    roots.add(root);
    root.addEventListener('submit', submit, true);
    let timer;
    const observe = () => {
      for (const form of root.querySelectorAll('form')) {
        const result = inspect(form);
        if (!result) continue;
        const state = lookup(form, result);
        if (state.ready) recordObservation(form, result);
      }
    };
    new MutationObserver(records => {
      for (const record of records) {
        if (['action','method','formaction','formmethod'].includes(record.attributeName)) {
          const changedForm = record.target.localName === 'form' ? record.target : record.target.form;
          if (changedForm) changes.set(changedForm, (changes.get(changedForm) || 0) + 1);
        }
        for (const node of record.addedNodes || []) {
          if (node.nodeType !== 1) continue;
          if (node.shadowRoot) scan(node.shadowRoot);
          for (const element of node.querySelectorAll?.('*') || []) if (element.shadowRoot) scan(element.shadowRoot);
        }
      }
      if (records.some(record => record.type === 'childList' ||
          ['action','method','formaction','formmethod','type','name','autocomplete'].includes(record.attributeName))) {
        clearTimeout(timer);
        timer = setTimeout(observe, 60);
      }
    }).observe(root, {childList:true,subtree:true,attributes:true,
      attributeFilter:['action','method','formaction','formmethod','type','name','autocomplete']});
    for (const element of root.querySelectorAll('*')) if (element.shadowRoot) scan(element.shadowRoot);
    observe();
  }
  globalThis.bbForms = async () => {
    const jobs = [];
    function collect(root) {
      for (const form of root.querySelectorAll('form')) {
        for (const button of [null,...Array.from(form.elements).filter(el=>el.matches('[formaction],[formmethod]'))]) {
          const result = inspect(form,button);
          if (result) jobs.push({form,button,state:lookup(form,result)});
        }
      }
      for (const el of root.querySelectorAll('*')) if (el.shadowRoot) collect(el.shadowRoot);
    }
    collect(document);
    await Promise.all(jobs.map(job=>job.state.promise));
    let level = 0;
    for (const {form,button} of jobs) {
      const verdict = inspect(form,button)?.verdict;
      level = Math.max(level, verdict === 'High Threat' ? 2 : verdict === 'Suspicious' ? 1 : 0);
    }
    return {level, partial:jobs.some(job=>!job.state.available)};
  };
  scan(document);
})();
