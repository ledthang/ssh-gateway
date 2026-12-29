'use strict';
const assert = require('node:assert/strict'),
  test = require('node:test');
const { loadConfig } = require('../src/config');
test('deployment defaults and build identity are deterministic', () => {
  const local = loadConfig({});
  assert.equal(local.PORT, 3000);
  assert.equal(local.MCP_PORT, 3001);
  assert.equal(local.BIND, '127.0.0.1');
  assert.equal(local.buildVersion, require('../package.json').version);
  const built = loadConfig({ SSH_GATEWAY_BUILD_REVISION: 'abcdef0123456789' });
  assert.equal(built.buildVersion, local.version + '+abcdef0');
  assert.throws(() => loadConfig({ SSH_GATEWAY_BUILD_REVISION: 'invalid' }), /Invalid build revision/);
  assert.throws(() => loadConfig({ PORT: '3001' }), /distinct/);
  for (const port of ['0', '-1', '65536', 'abc', '2.5'])
    assert.throws(() => loadConfig({ PORT: port }), /valid TCP port/);
});
