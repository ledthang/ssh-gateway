'use strict';
const { createHash, randomUUID } = require('node:crypto');
const { err } = require('../core/validation');
const { previewText, decodePreview, MAX_PREVIEW_BYTES } = require('./preview');
const optimistic = require('./optimistic-editor');

const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const conflict = () => err('File changed. Reopen it before editing again.', 409);
const unknownSave = () =>
  Object.assign(Error('Save outcome unknown. Reopen the file to verify it before editing again.'), { status: 502 });
const unsupported = () => err('This server cannot safely replace the file.', 501);

// Strict adapters can implement an atomic conditional replace. The built-in
// OpenSSH adapter uses a documented optimistic check and POSIX rename.
async function inspect({ adapter, sftp, call, guard, remotePath }) {
  if (!adapter || typeof adapter.inspect !== 'function' || typeof adapter.replaceStaged !== 'function') return null;
  let stamp;
  try {
    stamp = await adapter.inspect({ sftp, call, guard, path: remotePath });
  } catch {
    guard();
    return null;
  }
  guard();
  if (
    !stamp ||
    typeof stamp.version !== 'string' ||
    !stamp.version ||
    stamp.version.length > 512 ||
    typeof stamp.sha256 !== 'string' ||
    !/^[a-f0-9]{64}$/.test(stamp.sha256)
  )
    return null;
  return stamp;
}

async function snapshot(ctx) {
  const { sftp, call, remotePath } = ctx;
  if (!(await call(sftp, 'lstat', remotePath))?.isFile?.()) err('Only regular files can be edited', 415);
  const path = await call(sftp, 'realpath', remotePath);
  if (typeof path !== 'string' || !path.startsWith('/') || path.length > 2048 || /[\0\r\n]/.test(path))
    err('Invalid resolved path', 415);
  const { text, bytes } = await previewText({ ...ctx, remotePath: path, includeBytes: true });
  const stamp = await inspect({ ...ctx, remotePath: path });
  const hash = digest(bytes);
  if (stamp && stamp.sha256 !== hash) conflict();
  return { path, text, hash, version: stamp?.version, bom: bytes.subarray(0, 3).equals(Buffer.from([239, 187, 191])) };
}

async function openEditor(ctx) {
  const { session, remotePath } = ctx;
  ctx = { ...ctx, adapter: ctx.adapter ?? optimistic };
  session.fileEdit = null;
  const { path, text, hash, version, bom } = await snapshot(ctx);
  const endings = new Set(text.match(/\r\n|\r|\n/g));
  const result = { path, text };
  if (!version || endings.size > 1) return result;
  const token = randomUUID();
  session.fileEdit = { token, remotePath, path, version, hash, bom, eol: [...endings][0] || '\n' };
  return { ...result, token, ...(ctx.adapter === optimistic ? { optimistic: true } : {}) };
}

async function saveEditor(ctx, body, publishing) {
  ctx = { ...ctx, adapter: ctx.adapter ?? optimistic };
  const { session, remotePath, adapter, sftp, call, guard } = ctx;
  const edit = session.fileEdit;
  if (!edit || edit.token !== body.token || edit.remotePath !== remotePath) conflict();
  session.fileEdit = null;
  if (typeof body.text !== 'string' || !body.text.isWellFormed() || body.text.includes('\r')) err('Invalid text');
  const bytes = Buffer.from((edit.bom ? '\uFEFF' : '') + body.text.replaceAll('\n', edit.eol));
  if (bytes.length > MAX_PREVIEW_BYTES) err('Edited file exceeds 64 KiB', 413);
  decodePreview(bytes);
  const current = await snapshot(ctx);
  if (!current.version) unsupported();
  if (current.path !== edit.path || current.hash !== edit.hash || current.version !== edit.version) conflict();
  const stage = edit.path.slice(0, edit.path.lastIndexOf('/') + 1) + '.ssh-gateway-edit-' + randomUUID() + '.part';
  if (stage.length > 2048) err('Directory path is too long');
  let handle,
    created = false,
    consumed = false;
  try {
    handle = await call(sftp, 'open', stage, 'wx', { mode: 0o600 });
    created = true;
    for (let off = 0; off < bytes.length; off += 32768)
      await call(sftp, 'write', handle, bytes, off, Math.min(bytes.length - off, 32768), off);
    await call(sftp, 'close', handle);
    handle = null;
    guard();
    if (adapter !== optimistic) publishing();
    let outcome;
    try {
      outcome = await adapter.replaceStaged({
        sftp,
        call,
        guard,
        path: edit.path,
        originalPath: remotePath,
        version: edit.version,
        stage,
        sha256: digest(bytes),
        publishing
      });
      guard();
    } catch {
      throw unknownSave();
    }
    if (outcome === 'conflict') conflict();
    if (adapter === optimistic && outcome === 'refused') unsupported();
    if (outcome !== 'saved') throw unknownSave();
    consumed = true;
    return { ok: true };
  } finally {
    if (handle) await call(sftp, 'close', handle).catch(() => {});
    if (created && !consumed) await call(sftp, 'unlink', stage).catch(() => {});
  }
}
module.exports = { openEditor, saveEditor, unknownSave };
