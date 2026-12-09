import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './styles.css';

const xssTab = 'XSS Reports';
// Module 3 — dedicated credential form reports.
const credentialTab = 'Credential Harvesting Reports';
const tabs = ['Overview', 'Incident history', xssTab, credentialTab, 'Extension abuse alerts'];
const dayMs = 86400000;
const refreshIntervalMs = 5_000;
const time = value => new Date(value).toLocaleString();
async function read(path, signal) {
  const res = await fetch('/api/' + path, { signal });
  if (!res.ok) throw new Error('Reporting API returned ' + res.status);
  return res.json();
}

// Module 1 — URL model verdict and the strongest features.
function Explanation({ data, evidence, verdict }) {
  if (!data) return null;
  if (data.status !== 'Ready') return <p>Explanation: {data.status}</p>;
  const { probability, classificationThreshold, classificationComparison } = evidence;
  const thresholdPosition = probability === classificationThreshold
    ? 'equal to' : probability > classificationThreshold ? 'above' : 'below';
  const measured = data.factors.filter(f => f.observed);
  const strongest = predicate => measured.find(f => predicate(f.contribution));
  const drivers = [
    ['Raised the phishing score', strongest(value => value > 0)],
    ['Lowered the phishing score', strongest(value => value < 0)]
  ];
  return <section><h3>Why the model classified this URL as {verdict}</h3>
    <p>The phishing score was {(probability * 100).toFixed(2)}%, {thresholdPosition} the {classificationThreshold * 100}% classification threshold. High Threat requires a score {classificationComparison === 'gt' ? 'strictly above' : 'at or above'} that threshold.</p>
    <dl>{drivers.map(([label, factor]) => <React.Fragment key={label}><dt>{label}</dt>
      <dd>{factor ? <>{factor.label} · {factor.observation} ({factor.contribution > 0 ? '+' : ''}{factor.contribution.toFixed(3)} log-odds)</> : 'No measured URL feature contributed in this direction.'}</dd>
    </React.Fragment>)}</dl>
    <p>These are the strongest measured effects in each direction. TreeSHAP includes {measured.length} measured URL inputs and {data.factors.length - measured.length} inputs set to defaults. The baseline is {data.baseline.toFixed(3)} log-odds.</p>
    <table><thead><tr><th>Strongest inputs</th><th>Encoded value</th><th>Effect</th></tr></thead>
      <tbody>{data.factors.slice(0, 6).map(f => <tr key={f.feature}><td>{f.label}{!f.observed && <small>Extractor default · unmeasured</small>}</td>
        <td>{f.observation} <small>Value {f.value}</small></td><td>{f.contribution > 0 ? '+' : ''}{f.contribution.toFixed(3)}</td></tr>)}</tbody></table></section>;
}

// Shared by Modules 1, 2, 3 and 10 — incident details.
function Incident({ item }) {
  const e = item.evidence ?? {};
  return <article><h2>{item.target}</h2><p>{time(item.timestamp)} · Module {item.module}</p>
    <dl>{Object.entries({ Verdict: item.verdict, Reason: item.reason, Action: item.action, Outcome: item.outcome }).map(([k,v]) =>
      <React.Fragment key={k}><dt>{k}</dt><dd>{v}</dd></React.Fragment>)}</dl>
    {/* Module 1 — URL phishing score and warning threshold. */}
    {typeof e.probability === 'number' && <p>Phishing score <b>{(100*e.probability).toFixed(2)}%</b> · High threat {e.classificationComparison === 'gt' ? '>' : '≥'} {100*e.classificationThreshold}% · Warning &gt; {100*e.warningThreshold}%</p>}
    {/* Module 2 — static findings and confirmed script request blocks. */}
    {item.module === 2 && <section className="xss-evidence">
      <h3>Why BrowseBlock flagged this script</h3>
      <p>{item.scriptAnalysis || item.reason}</p>
      {e.source && <dl><dt>Input</dt><dd><code>{e.source}</code></dd>
        <dt>Operation</dt><dd><code>{e.sink}</code></dd></dl>}
      {e.resourceHost && <dl><dt>Script host</dt><dd>{e.resourceHost}</dd>
        <dt>Block rule</dt><dd>{e.ruleId}</dd></dl>}
      {e.source && e.sink !== 'script.src' &&
        <p>Static analysis identified a risky pattern. Script execution was unverified.</p>}
    </section>}
    {/* Module 3 — bounded form evidence and server-side interpretation. */}
    {item.module === 3 && <section className="credential-evidence"><h3>Why BrowseBlock flagged this login</h3>
      <p>Page: <code>{e.pageHost}</code> · Form destination: <code>{e.destinationHost || 'Unsupported target'}</code></p>
      <dl><dt>Domain relationship</dt><dd>{item.credentialAnalysis?.relationship || e.relationship}</dd>
        <dt>Recognized brand</dt><dd>{e.brand || 'None recognized'}</dd>
        <dt>Local reputation</dt><dd>{item.credentialAnalysis?.reputation || 'Unknown'}</dd>
        <dt>Backend assessment</dt><dd>{item.credentialAnalysis?.verdict || 'Unavailable'}</dd>
        <dt>Browser outcome</dt><dd>{item.outcome}</dd></dl>
      {item.credentialAnalysis?.factors?.length > 0 && <ul>{item.credentialAnalysis.factors.map(f => <li key={f}>{f}</li>)}</ul>}
      <p>Detection uses form metadata and hostnames. A warning is an assessment, not proof that credentials were sent.</p>
    </section>}
    {/* Shared incident errors and Module 10 permission risk factors. */}
    {e.error && <p>{e.error}</p>}{e.riskFactors && <ul>{e.riskFactors.map(f => <li key={f}>{f}</li>)}</ul>}
    {/* Module 1 — TreeSHAP explanation. */}
    <Explanation data={item.explanation} evidence={e} verdict={item.verdict}/></article>;
}

// Module 10 — Sentry matches, extension permissions, and scan status.
function ExtensionAbuseAlerts({ data }) {
  if (data.timestamp == null) {
    return <section><h2>Scan pending</h2><p>Use Scan installed extensions in the BrowseBlock popup to run your first scan.</p></section>;
  }

  const matches = data.entries.filter(({ sentry }) =>
    sentry && sentry !== 'No ID match' && sentry !== 'Outside scan scope');
  const scannedAt = <small>Last scan {time(data.timestamp)}</small>;

  if (!matches.length) {
    return <section role="status"><h2 className="safe-status">Safe</h2>
      <p>No abusive extension found</p>{scannedAt}</section>;
  }

  return <section><h2>{matches.length} {matches.length === 1 ? 'extension flagged' : 'extensions flagged'} by Sentry</h2>
    {scannedAt}
    {matches.map(({ info, sentry }) => <article key={info.id}>
      <h3>{info.name}</h3>
      <dl><dt>Chrome extension ID</dt><dd><code>{info.id}</code></dd>
        <dt>Sentry result</dt><dd>{sentry}</dd>
        <dt>Status</dt><dd>{info.enabled ? 'Enabled' : 'Disabled'}</dd>
        <dt>Extension permissions</dt><dd>{info.permissions?.join(', ') || 'None reported'}</dd>
        <dt>Host permissions</dt><dd>{info.hostPermissions?.join(', ') || 'None reported'}</dd>
      </dl>
    </article>)}
  </section>;
}

function Analytics({ totals, modules, usage }) {
  const counts = [0,0,0], days = new Map(), byModule = new Map();
  for (const r of totals) {
    if (['High Threat','Sentry ID match'].includes(r.verdict)) counts[0] += r.count;
    // Module 1 — count displayed URL warnings.
    if (r.outcome === 'Warning shown') counts[1] += r.count;
    // Module 10 — count successful extension disablements.
    if (r.outcome === 'Disabled') counts[2] += r.count;
    days.set(r.day,(days.get(r.day)||0)+r.count);
    byModule.set(r.module,(byModule.get(r.module)||0)+r.count);
  }
  return <><div className="stats">{['Threat detections','Warnings shown','Extensions disabled'].map((name,i)=><article key={name}><small>{name}</small><strong>{counts[i]}</strong></article>)}</div>
    <section><h2>Reports by day</h2>{days.size ? <div className="days">{Array.from(days).sort(([a],[b])=>b-a).map(([day,count])=><div key={day}><span>{new Date(day*dayMs).toISOString().slice(0,10)}</span><meter min="0" max={Math.max(...days.values())} value={count}/><b>{count}</b></div>)}</div>:<p>No reports in this period.</p>}</section>
    <section><h2>Protection modules and Chrome usage</h2>
      <p><strong>{usage.total.toLocaleString()} total tracked actions</strong> across BrowseBlock modules</p>
      <p>All-time counts of recorded scans and browser actions.</p>
      <div className="modules">{modules.map(m => {
        const active = m.status === 'Active';
        const actions = Object.entries(usage.counts[m.id] ?? {});
        const total = actions.reduce((sum, [, count]) => sum + count, 0);
        return <article className="module-card" key={m.id}>
          <small>{active && <i className="active-bulb" aria-hidden="true"/>}Module {m.id} · {m.status}</small>
          <h3>{m.name}</h3>
          {/* Module 1 — URL phishing classification threshold. */}
          {m.id === 1 && <span>High Threat when phishing score is above 90%</span>}
          {(active || m.status === 'Testing') && <><span>{byModule.get(m.id) || 0} reports in selection · {total.toLocaleString()} tracked actions</span>
            {actions.length > 0 && <ul className="usage-actions">{actions.map(([action, count]) =>
              <li key={action}>{action} <strong>{count.toLocaleString()}</strong></li>)}</ul>}
          </>}
        </article>;
      })}</div>
    </section></>;
}

function App() {
  const [tab,setTab]=useState('Overview'), [modules,setModules]=useState([]), [module,setModule]=useState(0);
  const [days,setDays]=useState(7), [page,setPage]=useState(0), [revision,refresh]=useState(0);
  const [historyResult,setHistory]=useState(null), [inventory,setInventory]=useState(null), [error,setError]=useState('');
  const [selected,select]=useState(null), [usage,setUsage]=useState(null);
  // Modules 2 and 3 — dedicated reports use the same paginated history API.
  const isXss = tab === xssTab;
  const isCredentials = tab === credentialTab;
  const historyModule = isXss ? 2 : isCredentials ? 3 : module;
  const historyKey = `${historyModule}/${page}/${days}`;
  const history = historyResult?.key === historyKey ? historyResult.data : null;
  function openTab(next) {
    if (tab === next) return;
    setTab(next);
    setPage(0);
    select(null);
    setError('');
  }
  useEffect(() => {
    const timer = window.setInterval(() => refresh(value => value + 1), refreshIntervalMs);
    return () => window.clearInterval(timer);
  }, []);
  useEffect(()=>{
    const controller=new AbortController();
    const load=path=>read(path,controller.signal);
    setError('');
    const since=days ? Date.now()-days*dayMs : 0;
    Promise.all([load('modules'),load('history?'+new URLSearchParams({module:historyModule,page,since})),load('inventory'),load('usage')])
      .then(([mods,hist,inv,activity])=>{if (!controller.signal.aborted) { setModules(mods); setHistory({key:historyKey,data:hist}); setInventory(inv); setUsage(activity); }})
      .catch(e=>{if (!controller.signal.aborted) setError(e.message);});
    return ()=>controller.abort();
  },[historyModule,historyKey,page,days,revision]);
  const current=history?.items.find(item=>item.id===selected) ?? history?.items[0];
  return <><header><div><b className="logo">BB</b><strong>BrowseBlock</strong><span>BB Web</span></div><nav>{tabs.map(t=><button key={t} aria-pressed={t===tab} onClick={()=>openTab(t)}>{t}</button>)}</nav></header>
    <main><div className="heading"><h1>{tab}</h1><button onClick={()=>refresh(v=>v+1)}>Refresh reports</button></div>
      {error && <p role="alert">{error}. Check the local reporting service.</p>}
      {tab!=='Extension abuse alerts' && <div className="controls">{!isXss && !isCredentials && <label>Module <select value={module} onChange={e=>{setModule(+e.target.value);setPage(0);}}><option value="0">All modules</option>{modules.map(m=><option key={m.id} value={m.id}>{m.id} · {m.name}</option>)}</select></label>}
        <label>Period <select value={days} onChange={e=>{setDays(+e.target.value);setPage(0);}}><option value="1">24 hours</option><option value="7">7 days</option><option value="30">30 days</option><option value="0">All time</option></select></label></div>}
      {!error && (tab === 'Extension abuse alerts' ? !inventory : !history) && <p role="status">Loading reports…</p>}
      {history && usage && tab==='Overview' && <Analytics totals={history.totals} modules={modules} usage={usage}/>}
      {/* Module 10 — latest extension abuse alerts. */}
      {inventory && !error && tab==='Extension abuse alerts' && <ExtensionAbuseAlerts data={inventory}/>}
      {history && (tab==='Incident history' || isXss || isCredentials) && <div className="split"><section><h2>{isXss ? 'XSS findings' : isCredentials ? 'Credential form findings' : 'Incident list'}</h2>{history.items.map(i=><button className="row" key={i.id} aria-pressed={i.id===current?.id} onClick={()=>select(i.id)}><b>{i.target}</b><small>{i.outcome} · {time(i.timestamp)}</small></button>)}
        {!history.items.length && <p>{isXss ? 'No XSS findings recorded in this period.' : isCredentials ? 'No credential form findings recorded in this period.' : 'No incidents in this selection.'}</p>}
        <div className="controls"><button disabled={!page} onClick={()=>setPage(page-1)}>Previous</button><button disabled={!history.more} onClick={()=>setPage(page+1)}>Next</button></div></section>
        {current && <Incident item={current}/>}</div>}
    </main></>;
}
createRoot(document.getElementById('root')).render(<App/>);
