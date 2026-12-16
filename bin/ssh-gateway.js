#!/usr/bin/env node
'use strict';
const path = require('node:path'),
  os = require('node:os');
const { version } = require('../package.json');
const [command = 'start', ...args] = process.argv.slice(2);
if (command === '--version' || command === '-v') {
  console.log(version);
} else if (command === '--help' || command === '-h' || command === 'help') {
  console.log(
    'Usage: ssh-gateway [start | --version | reset-admin OPTIONS | audit-retention OPTIONS]\nUse ssh-gateway reset-admin --help for account recovery options.\nLinux with Node.js 22.13+ and OpenSSH client tools.\nDATA_DIR defaults to ~/.local/share/ssh-gateway; Web and MCP bind to loopback by default.'
  );
} else {
  if (!['start', 'reset-admin', 'audit-retention'].includes(command) || (command === 'start' && args.length)) {
    console.error('Unknown command or arguments; see ssh-gateway --help');
    process.exitCode = 1;
  } else if (process.platform !== 'linux') {
    console.error('Native SSH Gateway requires Linux.');
    process.exitCode = 1;
  } else {
    process.env.DATA_DIR = path.resolve(
      process.env.DATA_DIR || path.join(os.homedir(), '.local', 'share', 'ssh-gateway')
    );
    if (command === 'start') {
      process.env.REQUIRE_ADMIN_MFA ??= 'true';
      require('../server').start();
    } else if (command === 'reset-admin') {
      process.argv = [process.argv[0], process.argv[1], ...args];
      require('./reset-admin');
    } else require('./audit-retention').run(args);
  }
}
