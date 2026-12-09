// Module 3 — local form metadata and Public Suffix List based domain assessment.
(() => {
  const {suffixes, intelligence} = globalThis.browseBlockCredentialData;
  const rules = new Set(suffixes);
  const host = value => {
    try {
      const parsed = new URL(value);
      return /^https?:$/.test(parsed.protocol) ? parsed.hostname.toLowerCase().replace(/\.$/, '') : '';
    } catch { return ''; }
  };
  const belongs = (name, domain) => name === domain || name.endsWith('.' + domain);

  function domain(name) {
    if (!name || name.includes(':') || /^\d+(\.\d+){3}$/.test(name)) return null;
    const labels = name.toLowerCase().replace(/\.$/, '').split('.');
    let size = 0, except = 0;
    for (let i = 0; i < labels.length; i++) {
      const tail = labels.slice(i).join('.');
      if (rules.has('!' + tail)) except = Math.max(except, labels.length - i - 1);
      if (rules.has(tail)) size = Math.max(size, labels.length - i);
      if (i && rules.has('*.' + tail)) size = Math.max(size, labels.length - i + 1);
    }
    if (except) size = except;
    return size && labels.length > size ? labels.slice(-(size + 1)).join('.') : null;
  }

  function brandFrom(text) {
    const normalized = String(text || '').slice(0, 400).toLowerCase();
    for (const brand of intelligence.brands) {
      if (brand.aliases.some(alias => new RegExp('(^|[^a-z0-9])' + alias + '($|[^a-z0-9])').test(normalized))) return brand;
    }
    return null;
  }

  function assess(meta) {
    const pageDomain = domain(meta.pageHost), destinationDomain = domain(meta.destinationHost);
    const relationship = meta.pageHost && meta.destinationHost && meta.pageHost === meta.destinationHost ||
      pageDomain && destinationDomain && pageDomain === destinationDomain ? 'Same site' :
      meta.pageHost && meta.destinationHost ? 'Cross site' : 'Unknown';
    const brand = intelligence.brands.find(item => item.id === meta.brand);
    const brandMismatch = Boolean(brand && !brand.domains.some(item => belongs(meta.pageHost, item)));
    const knownPhishing = intelligence.knownPhishingHosts.includes(meta.pageHost) ||
      intelligence.knownPhishingHosts.includes(meta.destinationHost);
    const insecure = meta.destinationProtocol === 'http:';
    const badTarget = !['http:', 'https:'].includes(meta.destinationProtocol);
    const getPassword = Boolean(meta.password && meta.method === 'get' && meta.explicitSubmission);
    const sensitive = meta.password || meta.otpField;
    const high = knownPhishing || sensitive && (brandMismatch || insecure || badTarget || getPassword ||
      relationship === 'Cross site' && (meta.username || meta.modal || meta.popup || meta.actionChanged)) ||
      brandMismatch && meta.username && meta.loginButton;
    const suspicious = high || relationship === 'Cross site' && (sensitive || meta.username) ||
      brandMismatch && meta.username || meta.actionChanged && sensitive || meta.popup && sensitive;
    return {verdict: high ? 'High Threat' : suspicious ? 'Suspicious' : 'No finding',
      evidence: {pageHost: meta.pageHost, destinationHost: meta.destinationHost,
        relationship, brand: meta.brand || null, brandMismatch, knownPhishing,
        password: Boolean(meta.password), otpField: Boolean(meta.otpField), username: Boolean(meta.username),
        loginButton: Boolean(meta.loginButton),
        modal: Boolean(meta.modal), popup: Boolean(meta.popup), actionChanged: Boolean(meta.actionChanged),
        insecure, badTarget, getPassword, method: meta.method}};
  }

  globalThis.browseBlockCredentialDetector = {host, domain, brandFrom, assess, belongs};
})();
