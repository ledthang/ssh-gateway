'use strict';
// Run only against a disposable local OpenSSH fixture with pinned host key.
const fs = require('node:fs'),
  os = require('node:os'),
  assert = require('node:assert/strict');
const { Client } = require('ssh2');
const { uploadNewFile } = require('../src/ssh/upload');
const { downloadFile } = require('../src/ssh/transfer');
const { once } = require('node:events');
const { createHash, randomUUID } = require('node:crypto');
const call = (channel, method, ...args) =>
  new Promise((resolve, reject) => {
    channel[method](...args, (error, value) => (error ? reject(error) : resolve(value)));
  });
async function main() {
  const [dir, port, mib, width] = process.argv.slice(2);
  const windowSize = Number(width),
    limit = Number(mib) * 2 ** 20;
  assert.ok([1, 8, 16, 32, 64].includes(windowSize));
  const client = new Client(),
    remotePath = dir + '/' + randomUUID();
  const pin = fs.readFileSync(dir + '/host.pub', 'utf8').split(' ')[1];
  client.connect({
    host: '127.0.0.1',
    port: Number(port),
    username: os.userInfo().username,
    privateKey: fs.readFileSync(dir + '/client'),
    hostVerifier: key => key.toString('base64') === pin
  });
  try {
    await once(client, 'ready');
    if (windowSize > 1) client.setNoDelay(true);
    const sftp = await call(client, 'sftp'),
      guard = () => {};
    const options = { sftp, call, guard, remotePath, windowSize, limit };
    const hash = createHash('sha256'),
      expected = createHash('sha256');
    async function* input() {
      for await (const chunk of fs.createReadStream(dir + '/input')) {
        expected.update(chunk);
        yield chunk;
      }
    }
    const source = input();
    const cpu = process.cpuUsage(),
      start = performance.now();
    await uploadNewFile({ ...options, source, expected: limit });
    const middle = performance.now();
    await downloadFile({
      ...options,
      meter: { start: guard, bytes: guard },
      write: chunk => {
        hash.update(chunk);
      }
    });
    const end = performance.now(),
      usage = process.cpuUsage(cpu);
    assert.ok(hash.digest().equals(expected.digest()));
    console.log(
      windowSize,
      ...[middle - start, end - middle].map(ms => (limit / ms / 1000).toFixed(2)),
      Math.round((usage.user + usage.system) / 1000),
      Math.round(process.resourceUsage().maxRSS / 1024)
    );
    await call(sftp, 'unlink', remotePath);
  } finally {
    client.end();
  }
}
main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
