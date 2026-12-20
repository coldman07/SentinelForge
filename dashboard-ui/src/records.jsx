import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowLeft, ArrowRight, Check, ChevronLeft, ChevronRight, Copy, Download, FileText,
  Globe2, KeyRound, MessageSquareText, Monitor, Search, Server, Terminal, X,
} from 'lucide-react';
import { categories, detail, incident, label, level, levels, number, pages, pageSize, request, time } from './data';
import examples from '../../rules/examples.json';

const columns = {
  alerts: ['Severity', 'Detection', 'Endpoint', 'Engine', 'Observed'],
  incidents: ['Severity', 'Incident', 'Alerts', 'Entities', 'Updated'],
  events: ['Category', 'Activity', 'Endpoint', 'Action', 'Observed'],
  hosts: ['Endpoint', 'Sensor', 'Platform', 'Sources', 'Agent', 'Events', 'Last event'],
};
const icons = { process: Terminal, network: Globe2, file: FileText, authentication: KeyRound };
const title = (row) => row.rule_titles?.filter(Boolean).join(', ') || row.rule_ids?.join(', ') || 'Rule match';
const engine = (row) => row.alert?.detection_type?.toUpperCase() || 'Sigma';
const platform = (host) => <span className="inline">{host.os === 'linux' ? <Server /> : <Monitor />}{host.host_id}</span>;
const severity = (row) => <span className={`severity ${level(row)}`}><i />{label(level(row))}</span>;

function cells(kind, row) {
  if (kind === 'hosts') {
    const sensor = row.sensor;
    const status = !sensor ? 'Unknown' : sensor.stale ? 'Overdue' : sensor.degraded || sensor.dropped ? 'Degraded' : 'Reporting';
    return [platform(row), <span className={`sensor ${status.toLowerCase()}`}><i />{status}</span>,
      label(row.os), row.sources.filter(Boolean).join(', ') || '—', row.version || '—', number(row.events), time(row.last_seen)];
  }
  if (kind === 'incidents') {
    const item = incident(row);
    return [severity(row), item.title || row.incident_id, item.alert_count ?? item.alerts?.length,
      item.entities?.length, time(row.updated_at)];
  }
  const host = platform({ host_id: row.host_id, os: (row.event || row.alert?.event)?.host?.os });
  if (kind === 'alerts') return [severity(row), title(row), host, engine(row), time(row.timestamp)];
  const Icon = icons[row.category] || FileText;
  return [<span className="inline"><Icon />{label(row.category)}</span>, detail(row), host, label(row.action), time(row.timestamp)];
}

function saveJSON(data, name) {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
  link.download = `sentinelforge-${name}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

export function Records({ kind, rows, preview, filter, change, open, go, loading, error, count, retry }) {
  const [input, setInput] = useState(filter.q);
  useEffect(() => {
    if (input === filter.q) return;
    const id = setTimeout(() => change({ q: input }), 250);
    return () => clearTimeout(id);
  }, [input, filter.q, change]);
  const shown = rows?.slice(0, preview ? 6 : pageSize) || [];
  const group = kind === 'events' ? 'categories' : 'severities';
  return <section className="panel records">
    {preview ? <div className="heading">
      <h2>Latest {kind === 'events' ? 'events' : 'detections'}</h2>
      <button className="link" onClick={() => go(kind)}>View all <ArrowRight size={15} /></button>
    </div> : <div className="filters">
      <label className="search"><Search size={16} />
        <input type="search" aria-label={`Search ${pages[kind]}`} maxLength="125" value={input}
          placeholder={kind === 'hosts' ? 'Search endpoint, source or OS' : 'Search records and evidence'}
          onChange={(e) => setInput(e.target.value)} />
      </label>
      {kind !== 'hosts' && <select className="control" aria-label={`Filter by ${group}`} value={filter.group}
        onChange={(e) => change({ group: e.target.value })}>
        <option value="">All {group}</option>
        {(kind === 'events' ? categories : levels).map((val) => <option value={val} key={val}>{label(val)}</option>)}
      </select>}
      {filter.host && <button className="control" onClick={() => change({ host: '' })}>{filter.host}<X size={14} /></button>}
      <button className="control export" disabled={!shown.length} onClick={() => saveJSON(shown, kind)}><Download size={15} />Export page</button>
    </div>}
    {error && <div role="alert" className="error">{error}<button className="link" onClick={retry}>Retry</button></div>}
    <div className="scroll">
      <table className={kind} aria-busy={loading}>
        <thead><tr>{columns[kind].map((name) => <th key={name}>{name}</th>)}<th aria-label="Details" /></tr></thead>
        <tbody>{shown.map((row, index) => {
          const id = row.incident_id || row.event_id || row.host_id;
          const inspect = () => open({ kind, row });
          return <tr key={`${id}-${index}`} onClick={inspect}>
            {cells(kind, row).map((value, i) => <td key={i} title={typeof value === 'string' ? value : undefined}>{value}</td>)}
            <td><button aria-label={`Inspect ${id}`} onClick={(e) => { e.stopPropagation(); inspect(); }}><ChevronRight size={16} /></button></td>
          </tr>;
        })}</tbody>
      </table>
    </div>
    {!shown.length && !error && <div className="empty">{loading ? 'Loading records…' : filter.q || filter.group || filter.host
      ? 'No records match these filters.' : `No ${kind === 'events' ? 'events' : pages[kind].toLowerCase()} in this window.`}</div>}
    {!preview && <div className="pager">
      <span>{shown.length ? `${number(filter.offset + 1)}–${number(filter.offset + shown.length)}` : '0 records'}
        {kind === 'hosts' && count > 500 ? ' · Inventory limited to 500 most recent endpoints' : ''}</span>
      <button className="control" aria-label="Previous page" disabled={!filter.offset} onClick={() => change({ offset: filter.offset - pageSize })}><ChevronLeft size={16} /></button>
      <button className="control" aria-label="Next page" disabled={rows?.length <= pageSize || !rows || filter.offset >= 100000}
        onClick={() => change({ offset: filter.offset + pageSize })}><ChevronRight size={16} /></button>
    </div>}
  </section>;
}

function Evidence({ item, go, ask }) {
  const [copy, setCopy] = useState('Copy');
  const { kind, row } = item;
  if (kind === 'hosts') return <>
    <h2>{row.host_id}</h2>
    <dl>{columns.hosts.slice(1).map((name, i) => <div key={name}><dt>{name}</dt><dd>{cells(kind, row)[i + 1]}</dd></div>)}</dl>
    {row.sensor ? <>
      <h3>Delivery since agent start</h3>
      <dl>{[['Last check-in', time(row.sensor.received)], ['Queued', number(row.sensor.queued)],
        ['Accepted', number(row.sensor.delivered)], ['Dropped', number(row.sensor.dropped)]].map(([name, value]) =>
        <div key={name}><dt>{name}</dt><dd>{value}</dd></div>)}</dl>
      <p>{row.sensor.stale ? 'No check-in for over two minutes. Verify connectivity and service state.'
        : row.sensor.degraded ? 'A sensor reported a collection problem. Check service logs.'
        : row.sensor.dropped ? 'The delivery queue lost events during this session.' : 'The agent checks in every 30 seconds.'}</p>
    </> : <p>No authenticated check-in in the last 30 days. Event timestamps alone cannot establish connectivity.</p>}
    <div className="actions">{['events', 'alerts'].map((key) =>
      <button className="control" key={key} onClick={() => go(key, { host: row.host_id })}>{pages[key]} <ArrowRight size={15} /></button>)}</div>
  </>;
  const attack = kind === 'incidents' ? incident(row) : null;
  const event = row.event || row.alert?.event;
  const json = JSON.stringify(row.event || row.alert || row.incident, null, 2);
  return <>
    {kind !== 'events' && severity(row)}
    <h2>{attack ? attack.title || 'Correlated activity' : row.alert ? title(row) : detail(row)}</h2>
    <dl>
      <div><dt>{attack ? 'Updated' : 'Observed'}</dt><dd>{time(row.updated_at || row.timestamp)}</dd></div>
      <div><dt>{attack ? 'Incident' : 'Event'} ID</dt><dd>{row.incident_id || row.event_id}</dd></div>
      {event && <>
        <div><dt>Endpoint</dt><dd>{row.host_id}</dd></div>
        <div><dt>Source</dt><dd>{[event.raw?.source, event.raw?.provider].filter(Boolean).join(' · ') || '—'}</dd></div>
        <div><dt>Action</dt><dd>{label(event.category)} · {label(event.action)}</dd></div>
      </>}
      {attack && <><div><dt>Entities</dt><dd>{attack.entities?.join(', ') || '—'}</dd></div>
        <div><dt>ATT&CK</dt><dd>{attack.techniques?.join(', ') || '—'}</dd></div></>}
    </dl>
    {kind !== 'events' && <button className="control emphasized" onClick={ask}><MessageSquareText size={16} />
      {attack ? 'Investigate incident' : 'Explain detection'}</button>}
    {row.alert?.matches?.map((rule, i) => <div className="match" key={i}><strong>{rule.title}</strong><code>{rule.rule_id}</code></div>)}
    {attack?.alerts?.length > 0 && <><h3>Linked detections</h3><ol className="chain">
      {attack.alerts.map((a, i) => <li key={i}><span>{time(a.timestamp)}</span><strong>{a.title || a.alert_id}</strong>{a.host}</li>)}
    </ol></>}
    <div className="raw-heading"><h3>JSON evidence</h3><button className="link" onClick={async () => {
      try { await navigator.clipboard.writeText(json); setCopy('Copied'); } catch { setCopy('Clipboard unavailable'); }
    }}>{copy === 'Copied' ? <Check /> : <Copy />}{copy}</button></div>
    <pre>{json}</pre>
  </>;
}

function Assistant({ context }) {
  const [question, setQuestion] = useState('');
  const [task, setTask] = useState(() => {
    if (context?.kind === 'alerts') return ['explain-alert', { alert_id: context.row.event_id }];
    if (context?.kind === 'incidents') return ['investigate-incident', { incident_id: context.row.incident_id }];
    return null;
  });
  const [answer, setAnswer] = useState(null);
  const [error, setError] = useState('');
  const busy = task && !answer && !error;
  useEffect(() => {
    if (!task) return;
    const controller = new AbortController();
    request(`assistant/${task[0]}`, controller.signal, task[1]).then(setAnswer).catch((e) => {
      if (!controller.signal.aborted) setError(e.message);
    });
    return () => controller.abort();
  }, [task]);
  return <>
    <p>Read-only analysis of recent evidence. Check conclusions against the cited events.</p>
    {task && <strong>{Object.values(task[1])[0]}</strong>}
    {busy && <p role="status">Reviewing evidence…</p>}
    {error && <p className="error" role="alert">{error}</p>}
    {answer && <>
      <p className="answer">{answer.answer}</p>
      <h3>Evidence · {answer.evidence_count || 0} records reviewed</h3>
      {answer.citations?.map((c, i) => <code key={i}>{c.event_id || String(c)}</code>)}
      {answer.unsupported_citations?.length > 0 && <p className="error">Unverified references: {answer.unsupported_citations.join(', ')}</p>}
    </>}
    <form onSubmit={(e) => {
      e.preventDefault();
      if (!question.trim() || busy) return;
      setAnswer(null); setError(''); setTask(['investigate', { question: question.trim() }]); setQuestion('');
    }}>
      <textarea rows="4" aria-label="Investigation question" placeholder="Ask about an endpoint, event or detection…"
        maxLength="4000" value={question} onChange={(e) => setQuestion(e.target.value)} />
      <button className="control emphasized" disabled={busy || !question.trim()}>Ask assistant <ArrowRight size={15} /></button>
    </form>
  </>;
}

function SigmaLab({ go }) {
  const [progress, setProgress] = useState('');
  const [finished, setFinished] = useState(false);
  const [error, setError] = useState('');
  const [run, setRun] = useState('');
  const controller = useRef(null);
  useEffect(() => () => controller.current?.abort(), []);
  const cases = Object.values(examples);
  const start = async () => {
    if (controller.current) return;
    controller.current = new AbortController();
    const { signal } = controller.current;
    const timeout = setTimeout(() => controller.current?.abort('timeout'), 30000);
    try {
      const id = `sf-lab-${crypto.randomUUID().slice(0, 8)}`;
      setRun(id);
      const expected = new Map();
      for (const sample of cases) {
        const event_id = crypto.randomUUID();
        setProgress(`Sending event ${expected.size + 1} of ${cases.length}…`);
        const response = await fetch('/v1/events', {
          method: 'POST', signal, redirect: 'error', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            event_id, timestamp: new Date().toISOString(), schema_version: '1.0',
            host: { host_id: `${id}-${sample.os}`, os: sample.os, os_version: 'synthetic', agent_version: 'sigma-demo' },
            category: sample.category, action: sample.action, [sample.category]: sample.positive,
            raw: { source: id, provider: sample.provider || 'synthetic' },
          }),
        });
        if (response.status !== 202) throw new Error(`Ingestion returned HTTP ${response.status}.`);
        expected.set(event_id, sample.id);
      }
      while (!signal.aborted) {
        const rows = await request(`alerts?q=${id}&limit=100`, signal);
        for (const row of rows) {
          if (row.rule_ids?.includes(expected.get(row.event_id))) expected.delete(row.event_id);
        }
        setProgress(`Verified ${cases.length - expected.size} of ${cases.length} rule matches.`);
        if (!expected.size) return;
        await new Promise((resolve) => setTimeout(resolve, 500));
      }
      signal.throwIfAborted();
    } catch (e) {
      if (signal.reason === 'timeout') setError('Some matches are missing. Check the detection worker and the installed rules.');
      else if (!signal.aborted) setError(e.message);
    } finally {
      clearTimeout(timeout);
      if (!signal.aborted || signal.reason === 'timeout') setFinished(true);
    }
  };
  return <>
    <h2>Test the detection pipeline</h2>
    <p>Send one synthetic event per bundled rule from two simulated endpoints. Examples include a Windows startup shortcut, a remote logon and a Linux service change.</p>
    <p>These records are stored in this lab and can trigger configured alert integrations. No commands run on your endpoints.</p>
    {progress && <p role="status">{progress}</p>}
    {error && <p className="error" role="alert">{error}</p>}
    {run ? <>
      <code>{run}</code>
      <button className="control" disabled={!finished} onClick={() => go('alerts', { q: run })}>View detections <ArrowRight size={15} /></button>
    </> : <button className="control emphasized" onClick={start}>Send {cases.length} test events</button>}
  </>;
}

function Setup() {
  return <>
    <h2>Connect a sensor</h2>
    <p>Install the mainframe on a dedicated Linux host. It exposes a mutual TLS listener for agents on port 8443. Keep this console on loopback.</p>
    <h3>Windows · ETW</h3>
    <p>Use the Windows agent package and run <code>install.ps1</code> as administrator. The service collects kernel process, file and network events, plus Security log sign-ins.</p>
    <h3>Linux · eBPF</h3>
    <p>Use the x86-64 agent package and run <code>install.sh</code> as root. The sensor attaches to process, file and connection tracepoints.</p>
    <h3>Verify ingestion</h3>
    <p>Issue a client certificate for each host. After installation, start a process on the monitored endpoint and check the event stream for its host ID and source.</p>
    <h3>Verify Sigma detection</h3>
    <p>Save a new text file named <code>sentinelforge-test.txt</code> with a line of text on the monitored endpoint. Look for “SentinelForge endpoint test file written” in Detections.</p>
    <p>Package commands and certificate requirements are in <code>deploy/README.md</code>.</p>
  </>;
}

export function Drawer({ item, open, go }) {
  const ref = useRef(null);
  const { kind, context } = item;
  const heading = { events: 'Event evidence', alerts: 'Detection details', incidents: 'Incident timeline',
    hosts: 'Endpoint details', assistant: 'Investigation assistant', setup: 'Sensor setup', lab: 'Sigma test' }[kind];
  useEffect(() => {
    const dialog = ref.current;
    dialog.showModal();
    return () => dialog.close();
  }, []);
  return <dialog ref={ref} aria-label={heading} onCancel={() => open(null)}
    onClick={(e) => { if (e.target === ref.current && e.clientX < e.target.getBoundingClientRect().left) open(null); }}>
    <div className="heading">{context && <button aria-label="Back to evidence" onClick={() => open(context)}><ArrowLeft /></button>}
      <h2>{heading}</h2><button className="control" aria-label="Close panel" onClick={() => open(null)}><X size={17} /></button>
    </div>
    <div className="drawer-body" key={kind}>
      {kind === 'lab' ? <SigmaLab go={go} /> : kind === 'assistant' ? <Assistant context={context} /> : kind === 'setup' ? <Setup />
        : <Evidence item={item} go={go} ask={() => open({ kind: 'assistant', context: item })} />}
    </div>
  </dialog>;
}
