import { $, node } from '../shared/dom.mjs';
import { state } from './state.mjs';
import { connectedTab } from './shell.mjs';

function metricBytes(value) {
  if (!Number.isFinite(value)) return '—';
  if (value >= 1073741824) return (value / 1073741824).toFixed(1) + ' GiB';
  if (value >= 1048576) return (value / 1048576).toFixed(1) + ' MiB';
  if (value >= 1024) return (value / 1024).toFixed(1) + ' KiB';
  return Math.round(value) + ' B';
}
function metricUptime(n) {
  if (!Number.isFinite(n)) return '—';
  const d = Math.floor(n / 86400),
    h = Math.floor((n % 86400) / 3600),
    m = Math.floor((n % 3600) / 60);
  return d ? d + 'd ' + h + 'h' : h ? h + 'h ' + m + 'm' : m + 'm';
}
function renderMetrics() {
  const tab = connectedTab(),
    root = $('hostMetrics');
  root.replaceChildren();
  root.hidden = !tab || state.view !== 'terminal';
  if (root.hidden) return;
  const metrics = tab.telemetry,
    stale = !metrics || Date.now() - (tab.telemetryReceived || 0) > 24000;
  if (metrics?.unsupported) {
    const message = node('span', metrics.os + ' · Linux metrics unsupported');
    message.className = 'metric muted';
    root.append(message);
    return;
  }
  if (stale) {
    const message = node(
      'span',
      tab.telemetryUnavailable ? 'Metrics unavailable · retrying' : metrics ? 'Metrics stale' : 'Sampling host…'
    );
    message.className = 'metric muted';
    root.append(message);
    return;
  }
  const add = (label, value, title) => {
    const item = node('span');
    item.className = 'metric';
    item.title = title || label;
    const prefix = node('span', label);
    prefix.className = 'muted';
    item.append(prefix, node('strong', value));
    root.append(item);
  };
  add('OS', metrics.os || '—', 'Remote operating system');
  add('CPU', Number.isFinite(metrics.cpu) ? Math.round(metrics.cpu) + '%' : '—', 'CPU usage, sampled from /proc/stat');
  add(
    'RAM',
    metrics.memory ? metricBytes(metrics.memory.used) + ' / ' + metricBytes(metrics.memory.total) : '—',
    'Memory used / total'
  );
  add(
    '↑',
    Number.isFinite(metrics.tx) ? metricBytes(metrics.tx) + '/s' : '—',
    'Aggregate transmit rate, excluding loopback'
  );
  add(
    '↓',
    Number.isFinite(metrics.rx) ? metricBytes(metrics.rx) + '/s' : '—',
    'Aggregate receive rate, excluding loopback'
  );
  add('Up', metricUptime(metrics.uptime), 'Remote uptime');
  add('Users', Number.isFinite(metrics.users) ? String(metrics.users) : '—', 'Logged-in sessions reported by who');
  for (const disk of metrics.disks || []) add(disk.mount, disk.percent + '%', 'Local filesystem usage: ' + disk.mount);
  if (!metrics.disks?.length) add('Disk', '—', 'Local filesystem usage unavailable');
}
function requestMetrics() {
  const tab = connectedTab();
  if (!tab || tab.telemetry?.unsupported || state.view !== 'terminal' || document.hidden) return;
  const now = Date.now();
  if (now - (tab.telemetryRequested || 0) < 8500) return;
  tab.telemetryRequested = now;
  tab.ws.send(JSON.stringify({ type: 'telemetry' }));
}
setInterval(() => {
  renderMetrics();
  requestMetrics();
}, 3000);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) {
    renderMetrics();
    requestMetrics();
  }
});

export { renderMetrics, requestMetrics };
