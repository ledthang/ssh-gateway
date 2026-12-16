'use strict';
const { err } = require('../core/validation');
const { transferLimit, checkSize } = require('../ssh/transfer');

function installLimits({ db, transaction, audit }) {
  db.exec(
    'CREATE TABLE IF NOT EXISTS sftp_limit(id INTEGER PRIMARY KEY CHECK(id=1),gib INTEGER NOT NULL CHECK(gib BETWEEN 1 AND 1024))'
  );
  const read = db.prepare('SELECT gib FROM sftp_limit WHERE id=1');
  const save = db.prepare('INSERT OR REPLACE INTO sftp_limit VALUES(1,?)');
  return {
    bytes: () => transferLimit(read.get()?.gib),
    update: (gib, actor) => {
      if (gib === undefined) err('Transfer limit required');
      transferLimit(gib);
      transaction(() => {
        save.run(gib);
        audit('user:' + actor.id, 'sftp.limit.update', String(gib));
      });
    }
  };
}
function rawUpload(req) {
  return req.method === 'POST' && req.headers['content-type'] === 'application/octet-stream';
}
function uploadMetadata(req, limit) {
  const length = req.headers['content-length'];
  if (length !== undefined) checkSize(Number(length), limit);
  let body;
  try {
    body = JSON.parse(decodeURIComponent(req.headers['x-file-metadata']));
  } catch {
    err('Invalid upload metadata');
  }
  if (!body || typeof body !== 'object') err('Invalid upload metadata');
  checkSize(body.size, limit);
  if (length !== undefined && Number(length) !== body.size) err('Upload size mismatch');
  return body;
}
async function downloadForm(req) {
  const parts = [];
  let size = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > 65536) err('Payload too large', 413);
    parts.push(chunk);
  }
  const fields = new URLSearchParams(Buffer.concat(parts).toString());
  req.headers['x-csrf-token'] = fields.get('csrf');
  try {
    const data = JSON.parse(fields.get('metadata'));
    if (data && typeof data === 'object' && !Array.isArray(data)) return data;
  } catch {}
  err('Invalid download metadata');
}
function attachment(res, name) {
  if (res.headersSent) return;
  const encoded = encodeURIComponent(name.toWellFormed()).replace(/'/g, '%27');
  res.writeHead(200, {
    'content-type': 'application/octet-stream',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'content-disposition': "attachment; filename*=UTF-8''" + encoded
  });
}
module.exports = { installLimits, rawUpload, uploadMetadata, downloadForm, attachment };
