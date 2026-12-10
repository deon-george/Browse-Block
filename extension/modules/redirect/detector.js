// Module 4 — bounded evidence for observed top-frame transitions.
export function assess(chain, known, result, interaction, blocked=false) {
  const hops = chain.slice(-20);
  const hosts = [hops[0].from,...hops.map(h=>h.to)].filter(Boolean);
  const loop = new Set(hosts).size < hosts.length && new Set(hosts).size > 1;
  const rapid = hops.length >= 3 && hops.at(-1).at-hops.at(-3).at <= 10000;
  const reasons = [];
  if (blocked) reasons.push('Destination matched a local blocking rule');
  if (known) reasons.push('Destination listed in the local phishing snapshot');
  if (result?.category === 'High Threat') reasons.push('Module 1 phishing score exceeded its warning threshold');
  const high = reasons.length > 0;
  if (loop) reasons.push('Repeated hostname in chain');
  if (rapid && hops.filter(h=>h.crossSite).length >= 3) reasons.push('Rapid redirects across sites');
  if (hops.some(h=>h.downgrade)) reasons.push('HTTPS to HTTP downgrade');
  if (!reasons.length) return null;
  return {verdict:high?'High Threat':'Suspicious', reason:reasons.join('. '),
    evidence:{hops,known,probability:result?.probability ?? null,interaction}};
}
