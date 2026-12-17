'use strict';
const http = require('node:http');
const accessRequestModule = require('../access/requests');
const { readWithLimit, send, listenerOptions, gate, configureListener } = require('./response');
const { storageError } = require('./control');
function createMcp({
  one,
  many,
  err,
  str,
  num,
  hash,
  webAuth,
  activeAgent,
  allowed,
  activeLease,
  validJob,
  manualApproval,
  accessRequests,
  retention,
  request,
  cancelJob,
  describeApproval,
  buildVersion,
  requestGate = gate(32, 4, 0, 2)
}) {
  const defs = [
    ['list_hosts', 'List identities granted to this agent', { type: 'object', properties: {} }],
    [
      'get_access_status',
      'Check access mode and current lease',
      { type: 'object', properties: { identity_id: { type: 'integer' } }, required: ['identity_id'] }
    ],
    [
      'request_access',
      'Request human owner review for temporary access. Submission does not grant a lease. Identical pending requests reuse their ID. For a newly authorized request after denial, expiry or revocation, pass the previous request ID as retry_of. Never automatically retry a denial.',
      {
        type: 'object',
        additionalProperties: false,
        properties: {
          identity_id: { type: 'integer', minimum: 1 },
          minutes: { type: 'integer', minimum: 1, maximum: 240 },
          purpose: { type: 'string', enum: accessRequestModule.purposes },
          retry_of: { type: 'string', format: 'uuid', description: 'Previous denied, expired or revoked request ID' }
        },
        required: ['identity_id', 'minutes', 'purpose']
      }
    ],
    [
      'get_access_request',
      'Check your access request status; approved includes the issued lease expiry and whether that lease is active.',
      {
        type: 'object',
        additionalProperties: false,
        properties: { request_id: { type: 'string', format: 'uuid' } },
        required: ['request_id']
      }
    ],
    [
      'execute',
      'Run a command or request approval; reuse request_id to recover an existing admission receipt without resubmitting',
      {
        type: 'object',
        properties: {
          identity_id: { type: 'integer' },
          command: { type: 'string' },
          request_id: { type: 'string', minLength: 1, maxLength: 80, pattern: '^[A-Za-z0-9_-]+$' }
        },
        required: ['identity_id', 'command']
      }
    ],
    [
      'execute_batch',
      'Submit up to 10 commands in order; returns per-item admission receipts and stops at the first error',
      {
        type: 'object',
        properties: { identity_id: { type: 'integer' }, commands: { type: 'array', items: { type: 'string' } } },
        required: ['identity_id', 'commands']
      }
    ],
    [
      'cancel_job',
      'Cancel a queued, pending, or running command owned by this agent',
      { type: 'object', properties: { job_id: { type: 'string' } }, required: ['job_id'] }
    ],
    [
      'get_job',
      'Check execution status and result availability',
      { type: 'object', properties: { job_id: { type: 'string' } }, required: ['job_id'] }
    ],
    [
      'get_approval_status',
      'Check approval status',
      { type: 'object', properties: { job_id: { type: 'string' } }, required: ['job_id'] }
    ]
  ].map(([name, description, inputSchema]) => ({ name, description, inputSchema }));
  function tool(a, name, args) {
    if (name === 'list_hosts')
      return many(
        'SELECT h.name host,i.username,i.id identity_id FROM identities i JOIN hosts h ON h.id=i.host_id'
      ).filter(i => allowed(a.id, i.identity_id));
    if (name === 'get_access_status') {
      const i = num(args.identity_id),
        t = allowed(a.id, i),
        lease = t?.mode === 'temporary' ? activeLease(a.id, i) : null;
      return {
        allowed: !!t,
        mode: t?.mode ?? 'denied',
        active_lease: !!lease,
        lease_expires: lease?.expires ?? null,
        human_approval_each_time: !!t && (t.mode === 'standing' || t.username === 'root' || manualApproval(a.id, i))
      };
    }
    if (name === 'request_access') return accessRequests.submit(a.id, args);
    if (name === 'get_access_request') return accessRequests.lookup(a.id, args);
    if (name === 'execute') return request(a.id, args.identity_id, args.command, args.request_id);
    if (name === 'execute_batch') {
      if (args.request_id !== undefined) err('request_id is supported only for execute');
      if (!Array.isArray(args.commands) || !args.commands.length || args.commands.length > 10)
        err('Batch size must be 1-10');
      if (allowed(a.id, num(args.identity_id))?.mode === 'standing')
        err('Standing access accepts one command per request', 403);
      // Preserve existing sequential stop-on-error semantics, but retain every
      // earlier receipt and explicitly identify items that were never attempted.
      const results = [];
      let stopped = false;
      for (const [index, command] of args.commands.entries()) {
        if (stopped) {
          results.push({ index, admission: 'not_attempted' });
          continue;
        }
        try {
          results.push({ ...request(a.id, args.identity_id, command), index, admission: 'admitted' });
        } catch (e) {
          if (storageError(e)) retention.fault();
          const rejected = Number.isInteger(e?.status) && e.status >= 400 && e.status < 500;
          results.push({
            index,
            admission: rejected ? 'rejected' : 'unknown',
            error: e?.status ? e.message : 'Tool execution failed'
          });
          stopped = true;
        }
      }
      return results;
    }
    if (name === 'cancel_job') return cancelJob(str(args.job_id, 80), 'agent:' + a.id, a.id);
    if (name === 'get_job' || name === 'get_approval_status') {
      const j = one('SELECT * FROM jobs WHERE id=? AND agent_id=?', str(args.job_id, 80), a.id);
      if (!j) err('Job not found', 404);
      const redact = retention.failed() || !validJob(j, allowed(a.id, j.identity_id)) || j.status === 'revoked';
      const { id, status, stdout, stderr, exit_code } = j;
      const waiting = status === 'pending' && !retention.failed() && validJob(j, allowed(a.id, j.identity_id), false);
      const result_availability = waiting
        ? 'pending'
        : redact
          ? 'unavailable'
          : ['queued', 'running', 'cancelling'].includes(status)
            ? 'pending'
            : stdout != null || stderr != null || exit_code != null
              ? 'available'
              : 'unavailable';
      return {
        id,
        status,
        result_availability,
        stdout: redact ? null : stdout,
        stderr: redact ? null : stderr,
        exit_code: redact ? null : exit_code,
        ...(name === 'get_approval_status' ? { approval: describeApproval(j) } : {})
      };
    }
    err('Tool not found', 404);
  }

  // Independent listener: never dispatch Web assets, API, cookies or PTY upgrades here.
  const admit = requestGate;
  const mcpServer = configureListener(
    http.createServer(listenerOptions, async (req, res) => {
      try {
        const pathname = new URL(req.url, 'http://localhost').pathname;
        if (pathname === '/healthz' && req.method === 'GET') return send(res, 200, { ok: true });
        // MCP multiplexes tools on one route. Only a live key may enter the
        // bounded overflow parser, and only cancellation may dispatch from it.
        const ordinary = admit(req, res, false, false, false);
        const busy = () => {
          res.setHeader('Connection', 'close');
          return send(res, 429, { error: 'Too many active requests' });
        };
        if (!ordinary && (pathname !== '/mcp' || req.method !== 'POST')) return busy();
        if (pathname !== '/mcp') return send(res, 404, { error: 'Not found' });
        if (req.method !== 'POST') return send(res, 405, { error: 'POST required' });
        if (!webAuth.sameOrigin(req)) return send(res, 403, { error: 'Cross-origin request rejected' });
        // Only account-owned scoped API keys authenticate to MCP.
        const token = (req.headers.authorization || '').match(/^Bearer (\S+)$/)?.[1];
        if (!token || !/^sgk_[A-Za-z0-9_-]{20,}$/.test(token)) return send(res, 401, { error: 'MCP API key required' });
        const tokenHash = hash(token);
        if (!activeAgent('hash', tokenHash)) return send(res, 401, { error: 'MCP API key required' });
        if (!ordinary && !admit(req, res, false, 'cancel')) return;
        const deadline = ordinary ? null : setTimeout(() => req.destroy(), 5000);
        let data;
        try {
          data = await readWithLimit(req, ordinary ? 65536 : 2048);
        } finally {
          clearTimeout(deadline);
        }
        const agent = activeAgent('hash', tokenHash);
        if (!agent) return send(res, 401, { error: 'MCP API key required' });
        if (!ordinary && (data.method !== 'tools/call' || data.params?.name !== 'cancel_job')) return busy();
        if (data.method === 'notifications/initialized') {
          res.writeHead(202);
          return res.end();
        }
        if (!['initialize', 'ping', 'tools/list', 'tools/call'].includes(data.method))
          return send(res, 200, { jsonrpc: '2.0', id: data.id, error: { code: -32601, message: 'Method not found' } });
        webAuth.touchKey(agent.key_id);
        let result;
        if (data.method === 'initialize')
          result = {
            protocolVersion: '2025-03-26',
            serverInfo: { name: 'ssh-gateway-mcp', version: buildVersion },
            capabilities: { tools: {} }
          };
        else if (data.method === 'tools/list') result = { tools: defs };
        else if (data.method === 'ping') result = {};
        else
          try {
            result = {
              content: [
                { type: 'text', text: JSON.stringify(tool(agent, data.params?.name, data.params?.arguments || {})) }
              ]
            };
          } catch (e) {
            if (storageError(e)) retention.fault();
            result = {
              content: [
                { type: 'text', text: JSON.stringify({ error: e.status ? e.message : 'Tool execution failed' }) }
              ],
              isError: true
            };
          }
        return send(res, 200, { jsonrpc: '2.0', id: data.id, result });
      } catch (e) {
        if (storageError(e)) retention.fault();
        if (!res.headersSent) send(res, e.status || 500, { error: e.status ? e.message : 'Internal server error' });
        if (!e.status) console.error('MCP request failed:', e.code || e.name || 'Error');
      }
    })
  );
  mcpServer.on('upgrade', (_req, socket) => socket.destroy());

  return { mcpServer, tool };
}
module.exports = { createMcp };
