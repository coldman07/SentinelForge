import React, { useState } from 'react';
import { Activity, ArrowRight, ArrowUpRight, Blocks, Monitor, ShieldAlert, Radio, Clock3 } from 'lucide-react';
import { categories, levels, label, number, time } from './data';

const metrics = [
  ['events', 'Events', Activity], ['hosts', 'Endpoints seen', Monitor],
  ['alerts', 'Detections', ShieldAlert], ['incidents', 'Incidents', Blocks],
];

function Metrics({ data, go }) {
  return <div className="metrics panel">
    {metrics.map(([key, title, Icon]) => <button key={key} onClick={() => go(key)}>
      <span><Icon size={16} />{title}<ArrowUpRight className="corner" size={15} /></span>
      <strong>{number(data?.totals[key])}</strong>
    </button>)}
  </div>;
}

function scale(max) {
  const factor = 10 ** Math.floor(Math.log10(Math.max(1, max / 4)));
  return Math.ceil(max / 4 / factor) * factor || 1;
}

function Timeline({ data, go }) {
  const [kind, setKind] = useState('events');
  const [hover, setHover] = useState(null);
  const points = data.series[kind];
  const groups = (kind === 'events' ? categories : levels).filter((key) => data.groups[kind][key]);
  const step = scale(Math.max(...points.map((p) => p.total)));
  const stamp = (i) => data.start + (data.end - data.start) * i / data.slots;
  const selected = hover == null ? null : points[hover];
  const interval = (data.end - data.start) / data.slots;
  return <section className="panel timeline">
    <div className="heading">
      <h2>Activity over time</h2>
      <div className="switch">
        {['events', 'alerts'].map((s) => <button key={s} aria-pressed={s === kind} onClick={() => setKind(s)}>
          {s === 'events' ? 'Events' : 'Detections'}
        </button>)}
      </div>
    </div>
    <div className="plot">
      {[4, 3, 2, 1, 0].map((n) => <div key={n} className="gridline" style={{ bottom: `${n * 25}%` }}>
        <span>{(n * step).toLocaleString('en', { notation: 'compact' })}</span>
      </div>)}
      <div className="bars" role="slider" tabIndex={0} aria-label="Activity by time interval"
        aria-valuemin={1} aria-valuemax={data.slots} aria-valuenow={(hover ?? 0) + 1}
        aria-valuetext={`${time(stamp(hover ?? 0))}: ${(selected || points[0]).total}`}
        onFocus={() => setHover((x) => x ?? 0)} onBlur={() => setHover(null)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowRight') setHover(Math.min((hover ?? 0) + 1, data.slots - 1));
          if (e.key === 'ArrowLeft') setHover(Math.max((hover ?? 0) - 1, 0));
          if (e.key === 'Escape') setHover(null);
        }}
        onPointerMove={(e) => {
          const { left, width } = e.currentTarget.getBoundingClientRect();
          setHover(Math.max(0, Math.min(data.slots - 1, Math.floor((e.clientX - left) * data.slots / width))));
        }} onPointerLeave={() => setHover(null)}>
        {points.map((p, i) => <div key={i} className={hover === i ? 'bar selected' : 'bar'}>
          {groups.map((name) => p[name] > 0 && <i key={name} className={name} style={{ height: `${p[name] * 25 / step}%` }} />)}
        </div>)}
      </div>
      {!groups.length && <span className="plot-empty">No detections in this window</span>}
      {selected && <div className="tooltip" style={{ left: `clamp(75px, ${(hover + .5) * 100 / data.slots}%, 100% - 86px)` }}>
        <span>{time(stamp(hover))}</span>
        {groups.map((name) => selected[name] > 0 && <div key={name}><i className={name} />{label(name)}<b>{number(selected[name])}</b></div>)}
        <div>Total <b>{number(selected.total)}</b></div>
      </div>}
      <div className="ticks">{[0, 12, 24, 36, 48, 60, 72].map((i) =>
        <span key={i}>{time(stamp(i), interval > 3600000 ? 'date' : 'clock')}</span>)}</div>
    </div>
    <div className="legend">
      {groups.map((key) => <button key={key} onClick={() => go(kind, { group: key })}><i className={key} />{label(key)}</button>)}
    </div>
  </section>;
}

function Distribution({ data, go }) {
  const total = data.totals.alerts;
  const values = data.groups.alerts;
  const keys = levels.filter((key) => key !== 'unknown' || values.unknown);
  let offset = 0;
  return <section className="panel distribution">
    <div className="heading"><h2>Detection severity</h2><button onClick={() => go('alerts')} aria-label="View detections"><ArrowUpRight size={17} /></button></div>
    <div className="breakdown">
      <div className="donut">
        <svg viewBox="0 0 120 120" aria-hidden="true">
          <circle cx="60" cy="60" r="51" />
          {keys.map((key) => {
            if (!values[key]) return null;
            const pct = values[key] / total * 100;
            const start = offset;
            offset += pct;
            const gap = pct === 100 ? 0 : Math.min(.65, pct / 3);
            return <circle key={key} className={key} cx="60" cy="60" r="51" pathLength="100"
              strokeDasharray={`${pct - gap} ${100 - pct + gap}`} strokeDashoffset={-start} />;
          })}
        </svg>
        <div><strong>{number(total)}</strong><span>Total</span></div>
      </div>
      <div className="levels">
        {keys.map((key) => <button key={key} onClick={() => go('alerts', { group: key })}>
          <i className={key} />{label(key)} <b>{number(values[key] || 0)}</b>
        </button>)}
      </div>
    </div>
  </section>;
}

export function Overview({ data, go, showSetup, setHours, showLab }) {
  return <>
    <Metrics data={data} go={go} />
    {data && (data.totals.events || data.totals.alerts
      ? <div className="charts"><Timeline data={data} go={go} /><Distribution data={data} go={go} /></div>
      : <section className="panel quiet">
        <Radio size={32} strokeWidth={1.5} />
        <div><h2>No telemetry in this window</h2>
          <p>{data.latest ? `Last event received ${time(data.latest)}.` : showLab
            ? 'Try the built-in Sigma rules with sample events, or connect a sensor.'
            : 'Connect a Windows or Linux sensor to start collecting events.'}</p>
        </div>
        <div className="actions">
          {data.latest > data.end - 2160 * 3600000 && <button className="control" onClick={() => setHours(2160)}><Clock3 size={15} />Last 90 days</button>}
          <button className="control" onClick={showSetup}>Sensor setup <ArrowRight size={15} /></button>
          {showLab && <button className="control emphasized" onClick={showLab}>Test Sigma rules</button>}
        </div>
      </section>)}
  </>;
}
