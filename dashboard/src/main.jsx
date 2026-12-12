import React, { useCallback, useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { startDimFlashes } from '../../extension/dim-flashes.mjs';
import BrowserActivity from './BrowserActivity.jsx';
import './styles.css';

const xssTab = 'XSS Reports';
// Module 3 — dedicated credential form reports.
const credentialTab = 'Credential Harvesting Reports';
// Module 4 — redirect history.
const redirectTab = 'Redirect Reports';
// Module 5 — clickjacking history.
const frameTab = "Clickjacking Reports";
// Module 6 — mining history.
const miningTab = "Cryptojacking Reports";
const tabs = ['Overview', 'Incident history', xssTab, credentialTab, redirectTab, frameTab, miningTab, 'Extension abuse alerts'];
const dayMs = 86400000;
const refreshIntervalMs = 5_000;
const time = value => new Date(value).toLocaleString();
const isThreat = verdict => verdict === 'High Threat' || verdict === 'Sentry ID match';
async function read(path, signal) {
  const res = await fetch('/api/' + path, {
    signal,
    cache: 'no-store',
    headers: { 'Cache-Control': 'no-cache', Pragma: 'no-cache' }
  });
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

// Shared by Modules 1, 2, 3, 4 and 10 — incident details.
function IncidentLabels({ item }) {
  const severity = isThreat(item.verdict) ? 'high' : item.verdict === 'Suspicious' ? 'review' : 'neutral';
  return <span className="incident-labels">
    <span className={`incident-label severity-${severity}`}><span className="label-prefix">Verdict</span>{item.verdict}</span>
    <span className="incident-label outcome-label"><span className="label-prefix">Outcome</span>{item.outcome}</span>
  </span>;
}

function Incident({ item, moduleName }) {
  const e = item.evidence ?? {};
  return <article className="incident-detail">
    <p className="incident-meta">{moduleName ?? `Module ${item.module}`} · {time(item.timestamp)}</p>
    <h2>{item.target}</h2>
    <IncidentLabels item={item}/>
    <dl className="incident-context"><dt>Reason</dt><dd>{item.reason}</dd><dt>Action</dt><dd>{item.action}</dd></dl>
    {/* Module 1 — URL phishing score and QR source context. */}
    {item.module === 1 && e.source === 'QR code' && <p>QR code scan · Displayed on {e.pageHost} · QR destination {item.target}</p>}
    {/* Module 6 — mining evidence and measurement limits. */}
    {item.module === 6 && <section><h3>Mining indicators</h3>
      {e.signals && <><p>Risk score: {e.score}</p><ul>{Object.entries(e.signals).map(([key,count]) =>
        <li key={key}>{({script:"Mining script request",inline:"Inline mining client pattern",pool:"Mining pool connection attempt",wasm:"WebAssembly resource",worker:"Worker resource"})[key]} × {count}</li>)}</ul></>}
      <p>Resource hosts: {item.miningAnalysis?.resourceHost || item.miningAnalysis?.resourceHosts?.join(", ") || "Unknown"}</p>
      <p>Page CPU usage and user consent: Unknown</p></section>}
    {/* Module 5 — iframe layout and destination reputation. */}
    {item.module === 5 && <section><h3>Iframe evidence</h3><p>Destination: {e.destinationHost || "Unknown"} · {item.clickjackingAnalysis?.relationship || "Unknown relationship"} · Reputation: {item.clickjackingAnalysis?.reputation || "Unknown"}</p><p>{e.layout ? [e.layout, e.size + " dimensions", e.positioned && "Positioned", e.elevated && "Raised stacking level", e.overlap && "Receives clicks above a control"].filter(Boolean).join(" · ") : "Request blocked by rule " + e.ruleId}</p><p>Embedded content: Unknown</p></section>}
    {/* Module 4 — observed redirects and destination evidence. */}
    {item.module === 4 && Array.isArray(e.hops) && <section className="redirects">
      <h3>Redirect evidence</h3>
      {item.redirectAnalysis && <p>{item.redirectAnalysis.redirects} redirects · {item.redirectAnalysis.domains} unique hosts</p>}
      <ol>{e.hops.map((h,i)=><li key={i}><b>{h.type}</b> · {time(h.at)}<br/>
        {h.from && <>{h.from} → </>}{h.to}{h.crossSite && ' · Cross-site'}{h.downgrade && ' · HTTPS to HTTP'}</li>)}</ol>
      <dl><dt>Phishing list</dt><dd>{e.known==null?'Unavailable':e.known?'Listed':'No match'}</dd>
        <dt>Module 1 score</dt><dd>{e.probability==null?'Unavailable':(100*e.probability).toFixed(2)+'%'}</dd>
        <dt>Recent interaction</dt><dd>{e.interaction?'Observed':'Not observed'}</dd></dl>
    </section>}
    {item.module === 1 && typeof e.probability === 'number' && <p>Phishing score <b>{(100*e.probability).toFixed(2)}%</b> · High threat {e.classificationComparison === 'gt' ? '>' : '≥'} {100*e.classificationThreshold}% · Warning &gt; {100*e.warningThreshold}%</p>}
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

function LoginModal({ open, onClose }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [notice, setNotice] = useState('');

  useEffect(() => {
    if (!open) return;
    const onKeyDown = e => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  function handleSubmit(e) {
    e.preventDefault();
    setPassword('');
    if (!username.trim()) {
      setNotice('Enter your username or email to continue.');
      return;
    }
    setNotice('BB Web runs locally for your Chrome profile; no external login service is configured.');
  }

  return <div className="modal-backdrop" onClick={e => { if (e.target === e.currentTarget) onClose(); }}>
    <section className="login-modal" role="dialog" aria-modal="true" aria-labelledby="login-dialog-title">
      <div className="login-modal-head">
        <h2 id="login-dialog-title">Login</h2>
        <button type="button" className="modal-close" aria-label="Close login dialog" onClick={onClose}>×</button>
      </div>
      <form className="login-form" onSubmit={handleSubmit}>
        <label>
          <span>Username or email</span>
          <input type="text" value={username} onChange={e => { setUsername(e.target.value); setNotice(''); }} placeholder="Enter username or email" autoFocus/>
        </label>
        <label>
          <span>Password</span>
          <input type="password" value={password} onChange={e => { setPassword(e.target.value); setNotice(''); }} placeholder="Enter password"/>
        </label>
        {notice && <p role="status" className="login-notice">{notice}</p>}
        <div className="login-actions">
          <button type="submit" className="login-submit">Login</button>
          <button type="button" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </section>
  </div>;
}

function ModuleFlipCard({ module: m, threatCount, actions, totalActions }) {
  const active = m.status === 'Active';
  const statusClass = active ? 'is-active' : m.status === 'Testing' ? 'is-testing' : 'is-planned';
  const [face, setFace] = useState('auto');
  const sheen = useRef(null);
  const flip = useRef(null);
  const toggleFace = () => setFace(current => current === 'back' ? 'front' : 'back');
  useEffect(() => {
    const surface = flip.current;
    const layer = sheen.current;
    const preference = matchMedia('(prefers-reduced-motion: reduce)');
    let animation;
    function playSheen(event) {
      if (event.target !== surface || event.propertyName !== 'transform' || preference.matches) return;
      animation?.cancel();
      animation = layer.animate([
        { backgroundPositionX: '-180px', opacity: 0 },
        { opacity: 1, offset: 0.28 },
        { backgroundPositionX: 'calc(100% + 180px)', opacity: 0 }
      ], { duration: 760, easing: 'ease-out' });
    }
    surface.addEventListener('transitionrun', playSheen);
    return () => {
      surface.removeEventListener('transitionrun', playSheen);
      animation?.cancel();
    };
  }, []);

  return <article
    className={`module-flip ${statusClass} show-${face}`}
    tabIndex={0}
    onClick={toggleFace}
    onPointerLeave={() => setFace(current => current === 'front' ? 'auto' : current)}
    onKeyDown={e => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        toggleFace();
      }
    }}
  >
    <DimFlashes count={1}/>
    <span ref={sheen} className="module-sheen" aria-hidden="true"/>
    <div ref={flip} className="module-flip-inner">
      <div className="module-card-front">
        <small className="module-face-status">{active && <i className="active-bulb" aria-hidden="true"/>}{m.status}</small>
        <h3>{m.name}</h3>
        {m.status !== 'Planned' && <span className="module-face-count">
          {threatCount == null ? 'Threat count pending' : <><strong>{threatCount.toLocaleString()}</strong> {threatCount === 1 ? 'threat' : 'threats'} in period</>}
        </span>}
      </div>
      <div className="module-card-back">
        <small className="module-status">
          {active && <i className="active-bulb" aria-hidden="true"/>}
          Module {m.id} · {m.status}
        </small>
        <h3>{m.name}</h3>
        {/* Module 1 — URL phishing classification threshold. */}
        {m.id === 1 && <p className="module-note">High Threat when phishing score is above 90%</p>}
        {(active || m.status === 'Testing') ? <>
          <p className="module-summary">
            <strong>{totalActions.toLocaleString()}</strong> all-time tracked actions
          </p>
          {actions.length > 0 && <ul className="usage-actions">{actions.map(([action, count]) =>
            <li key={action}><span>{action}</span><strong>{count.toLocaleString()}</strong></li>)}</ul>}
        </> : <p className="module-note">Planned protection module</p>}
      </div>
    </div>
  </article>;
}

function DimFlashes({ count }) {
  const layer = useRef(null);
  useEffect(() => startDimFlashes(layer.current, count), [count]);
  return <span ref={layer} className="dim-flashes" aria-hidden="true"/>;
}

function RecentThreats({ recent, failed, moduleNames, onOpen }) {
  return <section className="recent-threats" aria-labelledby="recent-threats-title">
    <div className="recent-threat-heading"><h2 id="recent-threats-title">Recent threats</h2><small>Across all modules · Selected period</small></div>
    {recent?.items.length ? <ul className="threat-feed">
      {recent.items.slice(0, 4).map(item => <li key={item.id}>
        <button type="button" className="threat-row" onClick={() => onOpen(item)}>
          <span className="threat-target"><strong>{item.target}</strong>
            <small>{moduleNames.get(item.module) ?? `Module ${item.module}`} · {time(item.timestamp)}</small></span>
          <IncidentLabels item={item}/><span className="threat-arrow" aria-hidden="true">›</span>
        </button>
      </li>)}
    </ul> : <p className="incident-meta">{failed ? 'Recent threats could not be loaded.' : recent
      ? 'No high-threat reports or Sentry matches in this period.' : 'Loading recent threats…'}</p>}
  </section>;
}

function Analytics({ totals, modules, usage, recent, recentFailed, moduleNames, onThreat }) {
  const counts = [0,0,0], days = new Map(), threatsByModule = new Map();
  for (const r of totals) {
    if (isThreat(r.verdict)) counts[0] += r.count;
    // Module 1 — count displayed URL warnings.
    if (r.outcome === 'Warning shown') counts[1] += r.count;
    // Module 10 — count successful extension disablements.
    if (r.outcome === 'Disabled') counts[2] += r.count;
    days.set(r.day,(days.get(r.day)||0)+r.count);
  }
  for (const r of recent?.totals ?? []) threatsByModule.set(r.module, (threatsByModule.get(r.module) ?? 0) + r.count);
  return <><div className="stats">{['Threat detections','Warnings shown','Extensions disabled'].map((name,i)=><article key={name}><small>{name}</small><strong>{counts[i]}</strong></article>)}</div>
    <RecentThreats recent={recent} failed={recentFailed} moduleNames={moduleNames} onOpen={onThreat}/>
    <section><h2>Reports by day</h2>{days.size ? <div className="days">{Array.from(days).sort(([a],[b])=>b-a).map(([day,count])=><div key={day}><span>{new Date(day*dayMs).toISOString().slice(0,10)}</span><meter min="0" max={Math.max(...days.values())} value={count}/><b>{count}</b></div>)}</div>:<p>No reports in this period.</p>}</section>
    <section><h2>Protection modules and Chrome usage</h2>
      <p><strong>{usage.total.toLocaleString()} total tracked actions</strong> across BrowseBlock modules</p>
      <p>Threat counts follow the selected period across all modules. Flip a card for its tracked actions.</p>
      <div className="modules">{modules.map(m => {
        const actions = Object.entries(usage.counts[m.id] ?? {});
        const total = actions.reduce((sum, [, count]) => sum + count, 0);
        return <ModuleFlipCard key={m.id} module={m} threatCount={recent ? threatsByModule.get(m.id) ?? 0 : null} actions={actions} totalActions={total}/>;
      })}</div>
    </section></>;
}

function App() {
  const [tab,setTab]=useState('Overview'), [modules,setModules]=useState([]), [module,setModule]=useState(0);
  const [days,setDays]=useState(7), [page,setPage]=useState(0), [revision,refresh]=useState(0);
  const [forceToken,setForceToken]=useState(0), [refreshing,setRefreshing]=useState(false);
  const [lastUpdated,setLastUpdated]=useState(null), [loginOpen,setLoginOpen]=useState(false);
  const [historyResult,setHistory]=useState(null), [inventory,setInventory]=useState(null), [error,setError]=useState('');
  const [selected,select]=useState(null), [usage,setUsage]=useState(null);
  const [recentResult, setRecentResult] = useState(null), [threatsOnly, setThreatsOnly] = useState(false);
  const [activity,setActivity]=useState(null), [activityFailed,setActivityFailed]=useState(false);
  const shell = useRef(null), header = useRef(null);
  useEffect(() => {
    const measure = () => shell.current.style.setProperty('--dashboard-header-height', `${header.current.offsetHeight}px`);
    const observer = new ResizeObserver(measure);
    measure();
    observer.observe(header.current);
    return () => observer.disconnect();
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    read('browser-activity', controller.signal).then(data => {
      if (controller.signal.aborted) return;
      setActivity(data);
      setActivityFailed(false);
    }).catch(() => {
      if (!controller.signal.aborted) setActivityFailed(true);
    });
    return () => controller.abort();
  }, [revision]);
  useEffect(() => {
    if (tab !== 'Overview') return;
    const controller = new AbortController();
    const since = days ? Date.now() - days * dayMs : 0;
    const query = new URLSearchParams({ since, threats_only: true });
    read('history?' + query, controller.signal).then(data => {
      if (!controller.signal.aborted) setRecentResult({ days, data });
    }).catch(() => {
      if (!controller.signal.aborted) setRecentResult({ days, failed: true });
    });
    return () => controller.abort();
  }, [tab, days, revision]);
  // Modules 2 and 3 — dedicated reports use the same paginated history API.
  const isXss = tab === xssTab;
  const isCredentials = tab === credentialTab;
  // Module 4 — use the existing paginated history endpoint.
  const isRedirect = tab === redirectTab;
  const isFrame = tab === frameTab;
  const isMining = tab === miningTab;
  const historyModule = isMining ? 6 : isFrame ? 5 : isRedirect ? 4 : isXss ? 2 : isCredentials ? 3 : module;
  const historyKey = `${historyModule}/${page}/${days}/${threatsOnly}`;
  const history = historyResult?.key === historyKey ? historyResult.data : null;
  function openTab(next) {
    if (tab === next) return;
    setTab(next);
    setPage(0);
    setThreatsOnly(false);
    select(null);
    setError('');
  }
  function openThreat(item) {
    setTab('Incident history');
    setModule(0);
    setPage(0);
    setThreatsOnly(true);
    select(item.id);
    setError('');
  }
  const forceRefresh = useCallback(() => {
    setError('');
    setRefreshing(true);
    setHistory(null);
    setInventory(null);
    setUsage(null);
    setForceToken(Date.now());
    refresh(v => v + 1);
  }, []);
  useEffect(() => {
    const timer = window.setInterval(() => refresh(value => value + 1), refreshIntervalMs);
    return () => window.clearInterval(timer);
  }, [forceToken]);
  useEffect(()=>{
    const controller=new AbortController();
    const bust = forceToken ? `_t=${forceToken}` : '';
    const load = (path, hasQuery = false) => read(bust ? `${path}${hasQuery ? '&' : '?'}${bust}` : path, controller.signal);
    setError('');
    const since=days ? Date.now()-days*dayMs : 0;
    Promise.all([load('modules'),load('history?'+new URLSearchParams({module:historyModule,page,since,threats_only:threatsOnly}), true),load('inventory'),load('usage')])
      .then(([mods,hist,inv,activity])=>{
        if (!controller.signal.aborted) {
          setModules(mods);
          setHistory({key:historyKey,data:hist});
          setInventory(inv);
          setUsage(activity);
          setLastUpdated(Date.now());
          setRefreshing(false);
        }
      })
      .catch(e=>{
        if (!controller.signal.aborted) {
          setError(e.message);
          setRefreshing(false);
        }
      });
    return ()=>controller.abort();
  },[historyModule,historyKey,page,days,threatsOnly,revision,forceToken]);
  const current=history?.items.find(item=>item.id===selected) ?? history?.items[0];
  const moduleNames = new Map(modules.map(item => [item.id, item.name]));
  const recent = recentResult?.days === days ? recentResult : null;
  return <div ref={shell} className="dashboard-shell">
    <div className="bb-crimson-mist dashboard-mist" aria-hidden="true"/>
    <header ref={header}>
      <DimFlashes count={4}/>
      <div className="header-top">
        <div className="brand"><img className="logo" src="/browseblock-logo.png" alt="" width="50" height="50" /><strong>BrowseBlock</strong><span>BB Web</span></div>
        <div className="header-actions">
          <button type="button" className="login-btn" onClick={()=>setLoginOpen(true)}>Login</button>
        </div>
      </div>
      <nav aria-label="Dashboard navigation">{tabs.map(t=><button key={t} aria-pressed={t===tab} onClick={()=>openTab(t)}>{t}</button>)}</nav>
    </header>
    <LoginModal open={loginOpen} onClose={()=>setLoginOpen(false)}/>
    <main className="dashboard-main">
      <BrowserActivity activity={activity} failed={activityFailed} modules={modules}/>
      <div className="dashboard-view" key={tab}>
      <div className="heading"><h1>{tab}</h1><div className="refresh-group">{lastUpdated && <small className="last-updated">Updated {time(lastUpdated)}</small>}<button type="button" className="refresh-btn" disabled={refreshing} onClick={forceRefresh}>{refreshing ? 'Refreshing…' : 'Refresh reports'}</button></div></div>
      {error && <p role="alert">{error}. Check the local reporting service.</p>}
      {tab!=='Extension abuse alerts' && <div className="controls">{!isMining && !isFrame && !isRedirect && !isXss && !isCredentials && <label>Module <select value={module} onChange={e=>{setModule(+e.target.value);setPage(0);}}><option value="0">All modules</option>{modules.map(m=><option key={m.id} value={m.id}>{m.id} · {m.name}</option>)}</select></label>}
        <label>Period <select value={days} onChange={e=>{setDays(+e.target.value);setPage(0);}}><option value="1">24 hours</option><option value="7">7 days</option><option value="30">30 days</option><option value="0">All time</option></select></label>
        {tab !== 'Overview' && <label className="threat-filter"><input type="checkbox" checked={threatsOnly}
          onChange={e => { setThreatsOnly(e.target.checked); setPage(0); select(null); }}/> Threats only</label>}
      </div>}
      {!error && (tab === 'Extension abuse alerts' ? !inventory : !history) && <p role="status">Loading reports…</p>}
      {history && usage && tab==='Overview' && <Analytics totals={history.totals} modules={modules} usage={usage}
        recent={recent?.data} recentFailed={recent?.failed} moduleNames={moduleNames} onThreat={openThreat}/>}
      {/* Module 10 — latest extension abuse alerts. */}
      {inventory && !error && tab==='Extension abuse alerts' && <ExtensionAbuseAlerts data={inventory}/>}
      {history && (tab==='Incident history' || isMining || isFrame || isRedirect || isXss || isCredentials) && <div className="split report-workspace"><section className="report-list"><h2>Incidents</h2>
        {history.items.map(item => <button className="row report-row" key={item.id} aria-pressed={item.id === current?.id} onClick={() => select(item.id)}>
          <strong>{item.target}</strong><small>{moduleNames.get(item.module) ?? `Module ${item.module}`} · {time(item.timestamp)}</small>
          <IncidentLabels item={item}/>
        </button>)}
        {!history.items.length && <p className="incident-meta">No {threatsOnly ? 'high-threat ' : ''}incidents in this selection.</p>}
        <div className="controls"><button disabled={!page} onClick={()=>setPage(page-1)}>Previous</button><button disabled={!history.more} onClick={()=>setPage(page+1)}>Next</button></div></section>
        {current && <Incident key={current.id} item={current} moduleName={moduleNames.get(current.module)}/>}</div>}
      </div>
    </main></div>;
}
createRoot(document.getElementById('root')).render(<App/>);
