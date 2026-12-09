// Module 2 — static analysis of bounded inline scripts in Chrome's isolated world.
(() => {
  function member(node) {
    if (node?.type !== 'MemberExpression') return;
    return node.computed ? node.property.value : node.property.name;
  }

  function input(node) {
    const field = member(node);
    if (['hash', 'search', 'href'].includes(field)) {
      const base = node.object;
      if (base.name === 'location' ||
          (member(base) === 'location' && ['window','document'].includes(base.object.name))) {
        return 'location.' + field;
      }
    }
    if (node?.type === 'CallExpression' && node.callee.name === 'atob' &&
        typeof node.arguments[0]?.value === 'string') return 'decoded literal';
  }

  function finding(node) {
    let sink, value;
    if (node.type === 'AssignmentExpression' && node.operator === '=') {
      sink = member(node.left);
      if (!['innerHTML','outerHTML'].includes(sink)) return;
      value = node.right;
    } else if (node.type === 'CallExpression') {
      sink = node.callee.name;
      if (sink !== 'eval') {
        sink = member(node.callee);
        if (node.callee.object?.name !== 'document' || !['write','writeln'].includes(sink)) return;
      }
      value = node.arguments[0];
    } else return;
    const source = input(value);
    if (source && (source !== 'decoded literal' || sink === 'eval')) return {source, sink};
  }

  globalThis.browseBlockInspectScript = function inspect(text, moduleScript = false) {
    if (text.length > 32768 || !/location|atob/.test(text)) return null;
    let tree;
    try { tree = acorn.parse(text, {ecmaVersion:'latest', sourceType:moduleScript ? 'module' : 'script'}); }
    catch { return null; }
    const pending = [tree];
    while (pending.length) {
      const node = pending.pop();
      const result = finding(node);
      if (result) return result;
      for (const value of Object.values(node)) {
        if (Array.isArray(value)) {
          for (const child of value) if (child?.type) pending.push(child);
        } else if (value?.type) pending.push(value);
      }
    }
    return null;
  };
})();
