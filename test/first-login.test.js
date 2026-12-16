'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict'),
  fs = require('node:fs'),
  path = require('node:path');
test('login is a dedicated document with separate forms', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'login.html'), 'utf8');
  assert.match(html, /<form id="loginForm" hidden>/);
  assert.match(html, /<form id="passwordForm" hidden>/);
  assert.match(html, /id="confirmPassword"/);
  assert.doesNotMatch(html, /id="terminalArea"|id="userList"|id="hostList"/);
});
