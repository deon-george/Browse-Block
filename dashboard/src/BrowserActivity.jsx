import React from 'react';

const number = value => value.toLocaleString();
const tabLabels = { sleeping: 'Sleeping', restricted: 'Restricted page', pending: 'Not sampled yet' };
function bytes(value) {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${value.toLocaleString(undefined, { maximumFractionDigits: 1 })} ${units[unit]}`;
}

export default function BrowserActivity({ activity, failed, modules }) {
  const { snapshot, threats } = activity ?? {};
  const tabs = snapshot?.tabs;
  const tabRows = tabs?.rows ?? [];
  const measuredTabs = snapshot?.resourceScope === 'accessible-frames'
    ? tabRows.filter(tab => tab.resources != null) : [];
  const resourceCount = measuredTabs.reduce((total, tab) => total + tab.resources, 0);
  const memory = snapshot?.systemMemory;
  const memoryUsed = memory?.available != null && memory.capacity > 0 && memory.available <= memory.capacity
    ? memory.capacity - memory.available : null;
  const drives = snapshot?.drives ?? [];
  const stale = snapshot && Date.now() - snapshot.timestamp > 180_000;

  return <aside className="browser-activity" aria-labelledby="browser-activity-title">
    <div className="activity-heading">
      <h2 id="browser-activity-title">Browser activity</h2>
      <small>{failed ? 'Could not refresh browser activity' : snapshot
        ? `${stale ? 'Last received' : 'Sampled'} ${new Date(snapshot.timestamp).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`
        : activity ? 'Waiting for a Chrome snapshot' : 'Loading browser activity…'}</small>
    </div>
    {tabs && <div className="activity-overview">
      <div><strong>{number(tabs.count)}</strong><span>Open tabs</span></div>
      {measuredTabs.length > 0 && <div><strong>{number(resourceCount)}</strong><span>Recorded resource loads</span></div>}
    </div>}
    <div className="activity-body" tabIndex={0} role="region" aria-label="Browser activity details">
      {(memory?.capacity > 0 || snapshot?.modelMemoryBytes != null) && <details open>
        <summary>Memory</summary>
        {memoryUsed != null && <meter className="memory-meter" min={0} max={memory.capacity}
          value={memoryUsed} aria-label="Device RAM in use"/>}
        <dl className="activity-values">
          {memoryUsed != null && <>
            <div><dt>Device RAM in use</dt><dd>{bytes(memoryUsed)}</dd></div>
            <div><dt>Device RAM available</dt><dd>{bytes(memory.available)}</dd></div>
          </>}
          {memory?.capacity > 0 && <div><dt>Device RAM total</dt><dd>{bytes(memory.capacity)}</dd></div>}
          {snapshot?.modelMemoryBytes != null && <div><dt>BrowseBlock model memory</dt><dd>{bytes(snapshot.modelMemoryBytes)}</dd></div>}
        </dl>
      </details>}
      {(snapshot?.localBytes != null || drives.length > 0) && <details open>
        <summary>Storage</summary>
        <dl className="activity-values">
          {snapshot.localBytes != null && <div><dt>BrowseBlock local data</dt><dd>{bytes(snapshot.localBytes)}</dd></div>}
          {drives.map((drive, index) => <div key={index}>
            <dt>{drive.type === 'removable' ? 'Removable drive' : 'Drive'} {index + 1}</dt>
            <dd>{drive.available != null && <>{bytes(drive.available)} free<br /></>}
              <small>{bytes(drive.capacity)} total</small></dd>
          </div>)}
        </dl>
      </details>}
      {tabs && <details>
        <summary>Resource loads by tab</summary>
        <small>{number(measuredTabs.length)} of {number(tabs.count)} tabs sampled for resource loads in accessible frames.</small>
        {tabRows.length < tabs.count && <small>Showing the first {number(tabRows.length)} tabs in this snapshot.</small>}
        <dl className="activity-values">{tabRows.map((tab, index) => <div key={index}>
          <dt>Tab {index + 1}{tab.active ? ' · Active' : ''}</dt>
          <dd>{snapshot.resourceScope === 'accessible-frames' && tab.resources != null
            ? number(tab.resources) : tabLabels[tab.resourceState] ?? 'Not sampled yet'}</dd>
        </div>)}</dl>
      </details>}
      {threats && modules.length > 0 && <details open>
        <summary>Threats by module</summary>
        <small>High-threat reports and Sentry matches from the last 7 days.</small>
        <dl className="activity-values">{modules.map(module => <div key={module.id}>
          <dt>{module.name}</dt><dd>{module.status === 'Planned' ? 'Planned' : number(threats[module.id] ?? 0)}</dd>
        </div>)}</dl>
      </details>}
    </div>
  </aside>;
}
