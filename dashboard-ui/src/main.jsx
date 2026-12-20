import React, { useCallback, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { ChevronDown, Clock3, MessageSquareText, Moon, Pause, Play, Radio, RefreshCw, Sun } from 'lucide-react';
import { pages, pageSize, request, summarize, time, windows } from './data';
import { Overview } from './overview';
import { Drawer, Records } from './records';
import './style.css';

const blank = { q: '', group: '', host: '', offset: 0 };
const route = () => Object.hasOwn(pages, location.hash.slice(1)) ? location.hash.slice(1) : 'overview';

function useFeed(path, tick) {
  const [state, set] = useState({});
  useEffect(() => {
    if (!path) return;
    const controller = new AbortController();
    set((s) => ({ ...(s.path === path ? s : {}), path, loading: true }));
    const timer = setTimeout(() => controller.abort('timeout'), 13000);
    request(path, controller.signal)
      .then((rows) => set({ path, rows, updated: Date.now() }))
      .catch((e) => {
        if (controller.signal.aborted && controller.signal.reason !== 'timeout') return;
        set((s) => ({ ...s, loading: false, error: controller.signal.aborted ? 'Request timed out.' : e.message }));
      }).finally(() => clearTimeout(timer));
    return () => { clearTimeout(timer); controller.abort(); };
  }, [path, tick]);
  return path && state.path === path ? state : { loading: Boolean(path) };
}

function Brand() {
  return <span className="brand">
    <svg viewBox="0 0 34 36" fill="currentColor" aria-hidden="true">
      <path d="M1 3h32l-4 7H13l2 3h13L16 33 4 13h8l4 7 2-3h-8z" />
    </svg>SentinelForge
  </span>;
}

function App() {
  const [page, setPage] = useState(route);
  const [hours, setWindow] = useState(24);
  const [filter, setFilter] = useState(blank);
  const [panel, open] = useState(null);
  const [tick, setTick] = useState(0);
  const [paused, setPaused] = useState(false);
  const [light, setLight] = useState(() => localStorage.getItem('sf-theme') === 'light');
  const refresh = useCallback(() => setTick((n) => n + 1), []);
  const preview = page === 'overview';
  const auto = !paused && !panel && !filter.offset;
  const needsOverview = preview || page === 'hosts';
  const overview = useFeed(needsOverview ? `overview?hours=${hours}` : null, tick);
  const sensors = useFeed(page === 'hosts' ? 'sensors' : null, tick);
  const data = summarize(overview.rows);
  const args = new URLSearchParams({ hours, limit: pageSize + 1, ...filter });
  const feed = useFeed(needsOverview ? null : `${page}?${args}`, tick);
  const recent = useFeed(preview ? `alerts?hours=${hours}&limit=6` : null, tick);
  const events = useFeed(preview ? `events?hours=${hours}&limit=6` : null, tick);
  const primary = needsOverview ? overview : feed;
  const loading = primary.loading || recent.loading || events.loading || sensors.loading;
  const error = primary.error || recent.error || events.error || sensors.error;

  const navigate = useCallback((key, values = {}) => {
    setPage(key); setFilter({ ...blank, ...values }); open(null);
    window.scrollTo(0, 0);
    if (route() !== key) history.pushState(null, '', `#${key}`);
  }, []);
  const change = useCallback((values) => setFilter((f) => ({ ...f, offset: 0, ...values })), []);
  const setHours = (value) => { setWindow(value); change({}); };
  useEffect(() => {
    const onRoute = () => navigate(route());
    window.addEventListener('popstate', onRoute);
    return () => window.removeEventListener('popstate', onRoute);
  }, [navigate]);
  useEffect(() => {
    if (!auto) return;
    const id = setInterval(() => { if (!document.hidden) refresh(); }, 15000);
    document.addEventListener('visibilitychange', refresh);
    return () => { clearInterval(id); document.removeEventListener('visibilitychange', refresh); };
  }, [auto, refresh]);
  useEffect(() => {
    document.documentElement.dataset.theme = light ? 'light' : 'dark';
    localStorage.setItem('sf-theme', light ? 'light' : 'dark');
  }, [light]);
  useEffect(() => { document.title = `${pages[page]} · SentinelForge`; }, [page]);
  const table = { filter, change, open, go: navigate, retry: refresh };
  const inventory = new Map(data?.hosts.map((row) => [row.host_id, row]));
  for (const sensor of sensors.rows || []) {
    // Check-ins are independent of the selected event window.
    inventory.set(sensor.host_id, { sources: [], events: 0, ...inventory.get(sensor.host_id),
      host_id: sensor.host_id, os: sensor.os, version: sensor.version, sensor });
  }
  const hosts = [...inventory.values()].filter((h) => [h.host_id, h.os, ...h.sources].join(' ').toLowerCase().includes(filter.q.toLowerCase()));
  const setup = () => open({ kind: 'setup' });
  const showLab = data?.lab_examples ? () => open({ kind: 'lab' }) : null;
  return <>
    <header><div className="wrap mast">
      <a href="#overview" aria-label="SentinelForge home"><Brand /></a>
      <nav aria-label="Main">
        {Object.entries(pages).map(([key, name]) => <a key={key} href={`#${key}`} aria-current={page === key ? 'page' : undefined}
          onClick={(e) => { if (!e.metaKey && !e.ctrlKey) { e.preventDefault(); navigate(key); } }}>{name}</a>)}
      </nav>
      <div className="actions">
        <button className="theme" title="Switch color theme" aria-label="Switch color theme" onClick={() => setLight(!light)}>
          {light ? <Moon size={17} /> : <Sun size={17} />}
        </button>
        <button className="control" onClick={() => open({ kind: 'assistant' })}><MessageSquareText size={16} />Assistant</button>
      </div>
    </div></header>
    <main className="wrap">
      <div className="page-heading">
        <h1>{preview ? 'Security overview' : pages[page]}</h1>
        <div className="actions">
          <span className={`sync ${error ? 'failed' : auto && primary.updated ? 'ok' : ''}`} role="status">
            <i />{error ? primary.updated ? `Stale · ${time(primary.updated, 'seconds')}` : 'Unavailable'
              : !auto ? 'Paused' : primary.updated ? `Updated ${time(primary.updated, 'seconds')}` : 'Connecting'}
          </span>
          {page === 'hosts' && <button className="control" onClick={setup}><Radio size={16} />Sensor setup</button>}
          <label className="window"><Clock3 size={15} /><select className="control" aria-label="Time window"
            value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            {Object.entries(windows).map(([n, text]) => <option key={n} value={n}>{text}</option>)}
          </select><ChevronDown size={14} /></label>
          <div className="refresh">
            <button className="control" title="Refresh" aria-label="Refresh data" onClick={refresh}><RefreshCw className={loading ? 'spin' : ''} size={15} /></button>
            <button className="control" disabled={!!filter.offset} title={filter.offset ? 'Auto-refresh paused while paging' : paused ? 'Resume 15s refresh' : 'Pause 15s refresh'}
              aria-label={paused ? 'Resume automatic refresh' : 'Pause automatic refresh'} onClick={() => setPaused(!paused)}>
              {paused || filter.offset ? <Play size={13} /> : <Pause size={13} />}
            </button>
          </div>
        </div>
      </div>
      {preview ? <>
        {overview.error && <div className="error" role="alert">{overview.error}<button className="link" onClick={refresh}>Retry</button></div>}
        <Overview data={data} go={navigate} setHours={setHours} showSetup={setup} showLab={showLab} />
        <Records {...table} kind="alerts" preview {...recent} />
        <Records {...table} kind="events" preview {...events} />
      </> : <Records key={`${page}-${filter.host}`} {...table} kind={page} {...primary} loading={loading}
        error={primary.error || (sensors.error && 'Sensor status unavailable.')} count={data?.host_count}
        rows={page === 'hosts' ? hosts?.slice(filter.offset, filter.offset + pageSize + 1) : feed.rows} />}
      <footer><span>Local time · {Intl.DateTimeFormat().resolvedOptions().timeZone}</span>
        {showLab && <button onClick={showLab}>Test Sigma rules</button>}
        <button onClick={setup}><Radio size={15} />Sensor setup</button></footer>
    </main>
    {panel && <Drawer item={panel} open={open} go={navigate} />}
  </>;
}

createRoot(document.getElementById('root')).render(<App />);
