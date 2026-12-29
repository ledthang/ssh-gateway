'use strict';

// Fixed, read-only Linux collector. No command input from the client, no sudo,
// no shell interpolation of host/user data, no writes to the interactive PTY.
const COMMAND = [
  'export LC_ALL=C',
  'os=$(uname -s 2>/dev/null) || exit 1',
  'printf \'os\\t%s\\n\' "$os"',
  '[ "$os" = Linux ] || exit 0',
  'awk \'/^cpu / {printf "cpu\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n",$2,$3,$4,$5,$6,$7,$8,$9; exit}\' /proc/stat 2>/dev/null',
  'awk \'/^MemTotal:/ {t=$2} /^MemAvailable:/ {a=$2} END {if(t>0 && a!="") printf "mem\\t%s\\t%s\\n",t,a}\' /proc/meminfo 2>/dev/null',
  'awk -F: \'NR>2 {gsub(/^[ \\t]+|[ \\t]+$/, "", $1); if($1!="lo"){split($2,v," "); printf "net\\t%s\\t%s\\t%s\\n",$1,v[1],v[9]}}\' /proc/net/dev 2>/dev/null',
  'awk \'{printf "up\\t%s\\n",$1;exit}\' /proc/uptime 2>/dev/null',
  'if command -v who >/dev/null 2>&1; then who 2>/dev/null | awk \'{n++} END {printf "users\\t%d\\n",n}\'; fi',
  'df -lPk 2>/dev/null | awk \'NR>1 && $6 ~ /^\\// && $1 !~ /^(tmpfs|devtmpfs|overlay)$/ && n<24 {p=$5;sub(/%$/,"",p);mount=$6;for(i=7;i<=NF;i++)mount=mount " " $i;printf "disk\\t%s\\t%s\\n",p,mount;n++}\''
].join('\n');
const INTERVAL_MS = 8000,
  MAX_BYTES = 16384,
  TIMEOUT_MS = 5000;
const num = s => (typeof s === 'string' && /^\d+$/.test(s) && Number.isSafeInteger(Number(s)) ? Number(s) : null);
const finite = s =>
  typeof s === 'string' && /^\d+(?:\.\d+)?$/.test(s) && Number.isFinite(Number(s)) ? Number(s) : null;
function parse(text, now = Date.now()) {
  const out = { os: null, cpu: null, mem: null, net: {}, uptime: null, users: null, disks: [], sampledAt: now };
  for (const line of text.split(/\r?\n/)) {
    const [tag, ...v] = line.split('\t');
    if (tag === 'os' && /^[A-Za-z0-9_.-]{1,40}$/.test(v[0] || '')) out.os = v[0];
    if (tag === 'cpu' && v.length === 8) {
      const n = v.map(num);
      if (n.every(x => x !== null)) {
        const total = n.reduce((a, b) => a + b, 0),
          idle = n[3] + n[4];
        if (Number.isSafeInteger(total) && total > 0) out.cpu = { total, idle };
      }
    }
    if (tag === 'mem' && v.length === 2) {
      const [total, available] = v.map(num);
      if (total > 0 && available !== null && available <= total && Number.isSafeInteger(total * 1024))
        out.mem = { total: total * 1024, used: (total - available) * 1024 };
    }
    if (
      tag === 'net' &&
      v.length === 3 &&
      /^[A-Za-z0-9_.:@-]{1,64}$/.test(v[0]) &&
      !['__proto__', 'constructor', 'prototype'].includes(v[0])
    ) {
      const rx = num(v[1]),
        tx = num(v[2]);
      if (rx !== null && tx !== null && Object.keys(out.net).length < 128) out.net[v[0]] = { rx, tx };
    }
    if (tag === 'up') out.uptime = finite(v[0]);
    if (tag === 'users') out.users = num(v[0]);
    if (
      tag === 'disk' &&
      v.length === 2 &&
      v[1].startsWith('/') &&
      v[1].length <= 256 &&
      !/[\x00-\x1f\x7f]/.test(v[1]) &&
      out.disks.length < 24
    ) {
      const percent = num(v[0]);
      if (percent !== null) out.disks.push({ mount: v[1], percent });
    }
  }
  return out;
}
function summarize(current, previous) {
  let cpu = null,
    rx = null,
    tx = null;
  if (previous && current.sampledAt > previous.sampledAt) {
    const elapsed = (current.sampledAt - previous.sampledAt) / 1000;
    if (elapsed >= 1 && elapsed <= 60 && current.cpu && previous.cpu) {
      const total = current.cpu.total - previous.cpu.total,
        idle = current.cpu.idle - previous.cpu.idle;
      if (total > 0 && idle >= 0 && idle <= total) cpu = (100 * (total - idle)) / total;
    }
    const interfaces = Object.keys(current.net),
      old = Object.keys(previous.net);
    if (
      elapsed >= 1 &&
      elapsed <= 60 &&
      interfaces.length &&
      interfaces.length === old.length &&
      interfaces.every(
        k =>
          Object.hasOwn(previous.net, k) &&
          current.net[k].rx >= previous.net[k].rx &&
          current.net[k].tx >= previous.net[k].tx
      )
    ) {
      rx = interfaces.reduce((n, k) => n + current.net[k].rx - previous.net[k].rx, 0) / elapsed;
      tx = interfaces.reduce((n, k) => n + current.net[k].tx - previous.net[k].tx, 0) / elapsed;
    }
  }
  return {
    os: current.os,
    cpu,
    memory: current.mem,
    rx,
    tx,
    uptime: current.uptime,
    users: current.users,
    disks: current.disks
  };
}
function collect(conn, live) {
  return new Promise((resolve, reject) => {
    let done = false,
      channel,
      bytes = 0,
      chunks = [];
    const finish = (error, result) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (error) {
        try {
          channel?.close();
        } catch {}
        reject(error);
      } else resolve(result);
    };
    const timer = setTimeout(() => finish(new Error('Telemetry timed out')), TIMEOUT_MS);
    if (!live()) return finish(new Error('Session closed'));
    try {
      conn.exec(COMMAND, (error, stream) => {
        if (error) return finish(error);
        if (done || !live()) {
          try {
            stream.close();
          } catch {}
          return finish(new Error('Session closed'));
        }
        channel = stream;
        stream.on('error', e => finish(e));
        stream.on('data', data => {
          if (done) return;
          bytes += data.length;
          if (bytes > MAX_BYTES) return finish(new Error('Telemetry output limit'));
          chunks.push(Buffer.from(data));
        });
        stream.stderr.on('data', data => {
          bytes += data.length;
          if (bytes > MAX_BYTES) finish(new Error('Telemetry output limit'));
        });
        stream.on('close', code => {
          if (!live() || code !== 0) return finish(new Error('Telemetry unavailable'));
          const sample = parse(Buffer.concat(chunks).toString('utf8'));
          if (!sample.os) return finish(new Error('Telemetry unavailable'));
          finish(null, sample);
        });
      });
    } catch (e) {
      finish(e);
    }
  });
}
// Only a visible client's request can trigger collection. No background timers.
async function sampleSession(session, live, now = Date.now()) {
  if (!session.channel || session.telemetryBusy || session.unsupportedOS || now < session.nextSampleAt) return;
  session.telemetryBusy = true;
  session.nextSampleAt = now + INTERVAL_MS;
  try {
    const sample = await collect(session.conn, live);
    if (!live()) return;
    if (sample.os !== 'Linux') {
      session.unsupportedOS = sample.os;
      return { metrics: { os: sample.os, unsupported: true } };
    }
    const metrics = summarize(sample, session.telemetryPrevious);
    session.telemetryPrevious = sample;
    session.telemetryFailures = 0;
    return { metrics };
  } catch {
    if (!live()) return;
    session.telemetryPrevious = null;
    const failures = (session.telemetryFailures = Math.min(4, (session.telemetryFailures || 0) + 1));
    session.nextSampleAt = now + Math.min(60000, INTERVAL_MS * 2 ** (failures - 1));
    return { unavailable: true };
  } finally {
    session.telemetryBusy = false;
  }
}
module.exports = { COMMAND, INTERVAL_MS, parse, summarize, collect, sampleSession };
