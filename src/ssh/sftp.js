'use strict';
const { STREAM_WINDOW } = require('./request-window');
const path = require('node:path');
const { WebSocket } = require('ws');
const { promiseSSH } = require('./connection');
const { actorName } = require('../core/principal');
const { uploadNewFile, unknownPublication } = require('./upload');
const { downloadFile, downloadBufferedFile, transferLimit } = require('./transfer');
const { openEditor, saveEditor, unknownSave } = require('./editor');
const { validateMode, changeMode } = require('./permissions');
const { previewText } = require('./preview');
const MAX_FILE = 8 * 1024 * 1024,
  MAX_ENTRIES = 10000,
  MAX_LIST_BYTES = 4 * 1024 * 1024;
const fail = (message, status) => Object.assign(Error(message), { status });
const validTransferId = id => typeof id === 'string' && /^[a-f0-9]{32}$/.test(id);
function validateRemotePath(value) {
  if (typeof value !== 'string' || !value || value.length > 2048 || /[\0\r\n]/.test(value))
    throw Object.assign(new Error('Invalid remote path'), { status: 400 });
  return value;
}

function createSftp({
  fileEditor,
  limits = { bytes: transferLimit },
  DIR,
  knownHosts,
  getTarget,
  exec,
  sessions,
  authorized,
  webAuth,
  required,
  safeAudit,
  connect = promiseSSH,
  timeoutMs = 30000,
  transferIdleMs = 60000
}) {
  const independent = new Set(),
    operations = new Set();
  const rawCall = (sftp, method, ...args) =>
    new Promise((resolve, reject) =>
      sftp[method](...args, (error, ...values) =>
        error ? reject(error) : resolve(values.length < 2 ? values[0] : values)
      )
    );
  function activeTransfer(body, actor) {
    if (actor.source !== 'session' || !webAuth.stillActive(actor)) throw fail('Live browser session required', 403);
    if (
      !validTransferId(body.transfer_id) ||
      !Number.isSafeInteger(body.identity_id) ||
      typeof body.session_id !== 'string'
    )
      throw fail('Invalid transfer reference', 400);
    const session = sessions.get(body.session_id);
    const slot =
      session &&
      [...operations].find(
        entry =>
          entry.session === session &&
          entry.transferId === body.transfer_id &&
          entry.identity === body.identity_id &&
          entry.actor.id === actor.id &&
          entry.actor.sessionHash === actor.sessionHash
      );
    if (!slot?.abort || !webAuth.scope(actor, slot.permission) || !slot.live())
      throw fail('Transfer is not active yet or has already ended', 404);
    return slot;
  }
  function cancelTransfer(body, actor) {
    const slot = activeTransfer(body, actor);
    if (slot.progress.phase === 'publishing')
      throw fail('Upload is already being published; check the destination', 409);
    slot.abort('File transfer cancelled', 409);
    safeAudit(actorName(actor), 'sftp.transfer.cancel', slot.identity);
    return { ok: true };
  }
  async function handleSftp(pathname, body, actor, stream) {
    if (!pathname.startsWith('/api/sftp/')) return false;
    const action = pathname.slice('/api/sftp/'.length);
    if (action === 'cancel') return cancelTransfer(body, actor);
    if (action === 'transfer-status') {
      const session = sessions.get(body.session_id),
        last = session?.lastDownload;
      if (
        last &&
        validTransferId(body.transfer_id) &&
        last.id === body.transfer_id &&
        last.until > Date.now() &&
        actor.source === 'session' &&
        actor.sessionHash === session.actor.sessionHash &&
        actor.id === session.actor.id &&
        session.identity === body.identity_id &&
        webAuth.stillActive(actor) &&
        webAuth.scope(actor, 'sftp:read') &&
        authorized(session)
      ) {
        return last.result;
      }
      return { ...activeTransfer(body, actor).progress };
    }
    if (
      !['list', 'stat', 'download', 'preview', 'edit', 'save', 'upload', 'mkdir', 'chmod', 'rename', 'remove'].includes(
        action
      )
    )
      throw fail('Unknown SFTP operation', 404);
    const editing = action === 'edit' || action === 'save';
    const needsBoth = editing || action === 'chmod';
    if (['mkdir', 'upload', 'chmod'].includes(action) && body.mode !== undefined) validateMode(body.mode);
    if ((needsBoth || action === 'preview') && actor.source !== 'session')
      throw fail('Connected terminal session required', 403);
    const permission = ['list', 'stat', 'download', 'preview'].includes(action) ? 'sftp:read' : 'sftp:write';
    const identity = required(body.identity_id, actor, permission),
      remotePath = validateRemotePath(body.path);
    let session = null;
    const granted = scope => webAuth.scope(actor, scope) && webAuth.canIdentity(actor, identity, scope);
    const principalLive = () => {
      try {
        return (
          webAuth.stillActive(actor) &&
          granted(permission) &&
          (!needsBoth || granted('sftp:read')) &&
          !!getTarget(identity)
        );
      } catch {
        return false;
      }
    };
    const live = () =>
      principalLive() &&
      (!session ||
        (sessions.get(body.session_id) === session &&
          session.actor.source === 'session' &&
          session.actor.sessionHash === actor.sessionHash &&
          session.identity === identity &&
          session.channel &&
          session.ws.readyState === WebSocket.OPEN &&
          authorized(session)));
    if (actor.source === 'session') {
      session = sessions.get(body.session_id);
      if (!session || !live()) throw fail('Connected terminal session required', 403);
    } else if (actor.source !== 'key') throw fail('SSH access denied', 403);
    if (!live()) throw fail('SSH access revoked', 403);
    const isTransfer = action === 'upload' || action === 'download';
    if (session && isTransfer && body.transfer_id !== undefined && !validTransferId(body.transfer_id))
      throw fail('Invalid transfer reference', 400);
    if (stream && (!session || !validTransferId(body.transfer_id)))
      throw fail('Connected transfer session required', 403);
    let ended = false;
    const guard = () => {
      if (ended || !live()) throw fail('SSH access revoked or disconnected', 403);
    };
    const call = async (sftp, method, ...args) => {
      guard();
      const result = await rawCall(sftp, method, ...args);
      guard();
      return result;
    };
    const runSftp = async (fn, total = null) => {
      guard();
      if (session && session.fileBusy) throw fail('File operation already running', 429);
      if (!session && independent.size >= 4) throw fail('Too many simultaneous API file operations', 429);
      const controller = new AbortController(),
        slot = {
          actor,
          identity,
          session,
          permission,
          needsBoth,
          live,
          transferId: session && isTransfer ? body.transfer_id : null,
          abort: null,
          progress: { phase: 'opening', bytes: 0, total }
        };
      operations.add(slot);
      if (session) session.fileBusy = true;
      else independent.add(slot);
      let conn = session?.conn,
        channel,
        timer,
        monitor,
        host;
      const disconnected = () => slot.abort?.('File transfer cancelled', 409);
      const close = () => {
        try {
          channel?.end();
        } catch {}
        if (!session)
          try {
            conn?.end();
          } catch {}
      };
      try {
        return await Promise.race([
          (async () => {
            if (!session) {
              const result = await connect(identity, getTarget, knownHosts, DIR, controller.signal);
              conn = result.conn;
              host = result.t;
              try {
                guard();
              } catch (e) {
                conn.end();
                throw e;
              }
            }
            // Avoid delayed acknowledgements stalling small SFTP packets on the shared TCP connection.
            if (stream) conn.setNoDelay?.(true);
            guard();
            channel = await new Promise((resolve, reject) => conn.sftp((e, s) => (e ? reject(e) : resolve(s))));
            try {
              guard();
            } catch (e) {
              channel.end();
              throw e;
            }
            const meter = {
              start: size => {
                if (stream && action === 'download') slot.progress.total = size ?? null;
                slot.progress.phase = action === 'upload' ? 'writing' : 'reading';
              },
              bytes: count => {
                slot.progress.bytes += count;
                if (slot.progress.total !== null && slot.progress.bytes > slot.progress.total)
                  slot.progress.total = null;
                if (count > 0 && isTransfer) timer.refresh();
              },
              publish: () => {
                slot.progress.phase = 'publishing';
              }
            };
            const result = await fn(channel, meter, controller.signal);
            guard();
            if (host) exec('UPDATE hosts SET last_connected=? WHERE id=?', Date.now(), host.host_id);
            return result;
          })(),
          new Promise((_, reject) => {
            const abort = (message, status) => {
              slot.abort = null;
              ended = true;
              controller.abort();
              close();
              reject(
                slot.progress.phase === 'publishing'
                  ? editing
                    ? unknownSave()
                    : unknownPublication(status)
                  : fail(message, status)
              );
            };
            slot.abort = (message = 'SSH access revoked or disconnected', status = 403) => abort(message, status);
            if (stream) {
              stream.res.once('close', disconnected);
              if (stream.res.destroyed) return disconnected();
            }
            timer = setTimeout(() => abort('File operation timed out', 504), isTransfer ? transferIdleMs : timeoutMs);
            monitor = setInterval(() => {
              if (!live()) abort('SSH access revoked or disconnected', 403);
            }, 250);
          })
        ]);
      } finally {
        stream?.res.off('close', disconnected);
        ended = true;
        operations.delete(slot);
        clearTimeout(timer);
        clearInterval(monitor);
        close();
        if (session) session.fileBusy = false;
        else independent.delete(slot);
      }
    };
    if (stream && action === 'upload') {
      const limit = limits.bytes();
      const { size, cleanupPending, modeUnconfirmed } = await runSftp(
        (sftp, meter) =>
          uploadNewFile({
            sftp,
            call,
            guard,
            remotePath,
            mode: body.mode,
            windowSize: STREAM_WINDOW,
            source: stream.req.iterator({ destroyOnReturn: false }),
            expected: body.size,
            limit,
            beforePublish: meter.publish,
            onStart: meter.start,
            onBytes: meter.bytes
          }),
        body.size
      );
      safeAudit(actorName(actor), 'sftp.upload', identity);
      if (cleanupPending) safeAudit(actorName(actor), 'sftp.upload.cleanup_pending', identity);
      return {
        ok: true,
        bytes: size,
        ...(modeUnconfirmed ? { mode_unconfirmed: true } : {}),
        ...(cleanupPending ? { cleanup_pending: true } : {})
      };
    }
    if (stream && action === 'download') {
      const finish = result => {
        session.lastDownload = { id: body.transfer_id, until: Date.now() + 120000, result };
      };
      session.lastDownload = null;
      try {
        const bytes = await runSftp((sftp, meter) =>
          downloadFile({
            sftp,
            remotePath,
            call,
            guard,
            limit: limits.bytes(),
            meter,
            windowSize: STREAM_WINDOW,
            write: stream.write
          })
        );
        safeAudit(actorName(actor), 'sftp.download', identity);
        finish({ phase: 'complete', bytes });
        return { bytes };
      } catch (e) {
        finish({ phase: 'failed', error: e.status ? e.message : 'Download interrupted' });
        throw e;
      }
    }
    if (action === 'upload') {
      if (
        typeof body.data !== 'string' ||
        body.data.length > Math.ceil((MAX_FILE * 4) / 3) + 16 ||
        !/^[A-Za-z0-9+/]*={0,2}$/.test(body.data)
      )
        throw Object.assign(new Error('Invalid upload data'), { status: 400 });
      const bytes = Buffer.from(body.data, 'base64');
      if (bytes.length > MAX_FILE) throw Object.assign(new Error('File size limit exceeded'), { status: 413 });
      const { cleanupPending, modeUnconfirmed } = await runSftp(
        (sftp, meter) =>
          uploadNewFile({
            sftp,
            call,
            guard,
            remotePath,
            mode: body.mode,
            bytes,
            beforePublish: meter.publish,
            onStart: meter.start,
            onBytes: meter.bytes
          }),
        bytes.length
      );
      safeAudit(actorName(actor), 'sftp.upload', identity);
      if (cleanupPending) safeAudit(actorName(actor), 'sftp.upload.cleanup_pending', identity);
      return {
        ok: true,
        bytes: bytes.length,
        ...(modeUnconfirmed ? { mode_unconfirmed: true } : {}),
        ...(cleanupPending ? { cleanup_pending: true } : {})
      };
    }
    if (editing) {
      const target = getTarget(identity);
      const result = await runSftp(async (sftp, meter) => {
        const ctx = { sftp, call, guard, session, remotePath, adapter: fileEditor };
        try {
          return action === 'edit' ? await openEditor(ctx) : await saveEditor(ctx, body, meter.publish);
        } catch (e) {
          if (e.status) throw e;
          guard();
          throw fail('Could not access the remote text file', 502);
        }
      });
      safeAudit(actorName(actor), 'sftp.' + action, identity);
      return action === 'edit' ? { ...result, host: target.host_name, account: target.username } : result;
    }
    if (action === 'preview') {
      const result = await runSftp(async sftp => {
        try {
          return await previewText({ sftp, call, guard, remotePath });
        } catch (e) {
          guard();
          if (e.status) throw e;
          throw fail('Could not preview the remote file', 502);
        }
      });
      safeAudit(actorName(actor), 'sftp.preview', identity);
      return result;
    }
    if (action === 'download') {
      const result = await runSftp(async (sftp, meter, signal) => ({
        filename: path.posix.basename(remotePath),
        ...(await downloadBufferedFile({ sftp, remotePath, call, guard, limit: MAX_FILE, meter, signal }))
      }));
      safeAudit(actorName(actor), 'sftp.download', identity);
      return result;
    }
    if (action === 'list') {
      const listing = await runSftp(async sftp => {
        const handle = await call(sftp, 'opendir', remotePath),
          values = [];
        let bytes = 0;
        try {
          while (true) {
            let page;
            try {
              page = await call(sftp, 'readdir', handle);
            } catch (e) {
              guard();
              if (e.code === 1) break;
              throw e;
            }
            if (page === false || !page?.length) break;
            for (const entry of page) {
              bytes += Buffer.byteLength(entry.filename || '') + 128;
              if (values.length >= MAX_ENTRIES || bytes > MAX_LIST_BYTES)
                throw fail('Directory listing limit exceeded', 413);
              values.push(entry);
            }
          }
        } finally {
          await rawCall(sftp, 'close', handle).catch(() => {});
        }
        return {
          path: remotePath,
          entries: values
            .map(entry => ({
              name: entry.filename,
              size: entry.attrs?.size || 0,
              mode: entry.attrs?.mode || 0,
              mtime: entry.attrs?.mtime || 0,
              is_dir: !!entry.attrs?.isDirectory?.()
            }))
            .filter(e => e.name !== '.' && e.name !== '..')
        };
      });
      safeAudit(actorName(actor), 'sftp.list', identity);
      return { ...listing, transfer_limit: limits.bytes() };
    }
    if (action === 'stat') {
      const stat = await runSftp(async sftp => {
        const result = await call(sftp, 'stat', remotePath);
        return {
          path: remotePath,
          size: result.size,
          mode: result.mode,
          is_dir: !!result.isDirectory?.(),
          mtime: result.mtime
        };
      });
      safeAudit(actorName(actor), 'sftp.stat', identity);
      return stat;
    }
    if (action === 'rename') {
      const to = validateRemotePath(body.to);
      await runSftp(sftp => call(sftp, 'rename', remotePath, to));
    } else if (action === 'mkdir') {
      await runSftp(sftp =>
        body.mode === undefined ? call(sftp, 'mkdir', remotePath) : call(sftp, 'mkdir', remotePath, { mode: body.mode })
      );
    } else if (action === 'chmod') {
      validateMode(body.mode);
      await runSftp(sftp =>
        changeMode({ sftp, call, guard, remotePath, expected: body.expected_mode, mode: body.mode })
      );
    } else if (action === 'remove') {
      const isDir = body.is_dir === true;
      await runSftp(sftp => call(sftp, isDir ? 'rmdir' : 'unlink', remotePath));
    }
    safeAudit(actorName(actor), 'sftp.' + action, identity);
    return { ok: true };
  }
  handleSftp.revoke = matches => {
    const losesFileGrant = entry => ['sftp:read', 'sftp:write'].some(permission => matches({ ...entry, permission }));
    for (const session of sessions.values())
      if (session.fileEdit && losesFileGrant({ session, identity: session.identity, actor: session.actor }))
        session.fileEdit = null;
    for (const slot of operations) if (matches(slot) || (slot.needsBoth && losesFileGrant(slot))) slot.abort?.();
  };
  return handleSftp;
}
module.exports = { createSftp, validateRemotePath };
