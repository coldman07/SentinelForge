export const pages = {
  overview: 'Overview', alerts: 'Detections', incidents: 'Incidents', events: 'Event stream', hosts: 'Endpoints',
};
export const windows = { 1: 'Last hour', 24: 'Last 24 hours', 168: 'Last 7 days', 720: 'Last 30 days', 2160: 'Last 90 days' };
export const levels = ['critical', 'high', 'medium', 'low', 'informational', 'unknown'];
export const categories = ['process', 'network', 'file', 'authentication', 'service', 'persistence'];
export const pageSize = 25;
export const number = (n) => n == null ? '—' : n.toLocaleString();
export const label = (s) => s ? String(s)[0].toUpperCase() + String(s).slice(1).replaceAll('_', ' ') : '—';
export const incident = (row) => row.incident?.incident || row.incident || {};
export const level = (row) => {
  const values = (row.levels || [incident(row).severity]).map((v) => String(v).toLowerCase());
  return levels.find((l) => values.includes(l)) || 'unknown';
};
export function time(value, format = 'full') {
  const d = new Date(value);
  if (!value || !Number.isFinite(d.valueOf())) return '—';
  const date = { month: 'short', day: 'numeric' };
  const clock = { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' };
  const options = { full: { ...date, ...clock, second: '2-digit' }, date, clock, seconds: { ...clock, second: '2-digit' } };
  return d.toLocaleString('en-US', options[format]);
}

export function detail({ event, category }) {
  const d = event?.[category] || {};
  if (category === 'network') {
    const ip = String(d.remote_address || '');
    return [ip.includes(':') ? `[${ip}]` : ip, d.remote_port].filter(Boolean).join(':') || '—';
  }
  return String(d.command_line || d.path || d.target || d.display_name || d.name || d.method || '—');
}

export function summarize(data) {
  if (!data) return null;
  const totals = { events: 0, alerts: 0, incidents: 0, hosts: data.host_count };
  const series = { events: [], alerts: [], incidents: [] };
  const groups = { events: {}, alerts: {}, incidents: {} };
  for (const kind of Object.keys(series)) {
    series[kind] = Array.from({ length: data.slots }, () => ({ total: 0 }));
  }
  for (const { kind, slot, name, count } of data.buckets) {
    const point = series[kind][slot];
    point.total += count;
    point[name] = count;
    groups[kind][name] = (groups[kind][name] || 0) + count;
    totals[kind] += count;
  }
  return { ...data, totals, series, groups };
}

export async function request(path, signal, body) {
  const res = await fetch(`/v1/${path}`, {
    cache: 'no-store', signal,
    ...(body && { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  });
  if (!res.ok) {
    const message = (await res.json().catch(() => null))?.error;
    if (message) throw new Error(message);
    if (res.status === 403) throw new Error('Access denied. Open the console on the gateway host.');
    if (res.status === 503) throw new Error(body ? 'Assistant unavailable. Check the assistant service and model.' : 'The event store is unavailable.');
    throw new Error(`Request failed (HTTP ${res.status}).`);
  }
  return res.json();
}
