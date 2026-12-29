const failures = new Map([
  [
    'parser_limit',
    [
      'Terminal output limit',
      'Terminal output exceeded the browser parser queue limit. This SSH session was closed. Select Reconnect.'
    ]
  ],
  [
    'parser_timeout',
    [
      'Terminal parser timeout',
      'Previous terminal output has not finished parsing. Reconnect is blocked; retry or close this tab and open a new session.'
    ]
  ],
  [
    'ready_timeout',
    ['Connection timeout', 'The SSH shell was not ready within 30 seconds. Check the connection and select Reconnect.']
  ],
  ['gateway', ['Gateway', 'The gateway could not open this terminal connection.']],
  ['browser', ['Browser to gateway', 'The browser could not open the terminal WebSocket.']],
  ['dns', ['Name resolution', 'The gateway could not resolve the host name.']],
  ['tcp', ['TCP connection', 'The gateway could not reach the SSH port.']],
  [
    'host_trust',
    [
      'Host trust',
      'The gateway could not verify the pinned host key. Verify the fingerprint independently before connecting.'
    ]
  ],
  ['authentication', ['Authentication', 'The gateway could not authenticate to SSH.']],
  ['terminal_startup', ['Terminal startup', 'SSH authenticated, but the terminal could not start.']],
  ['terminal_io', ['Terminal channel', 'The SSH terminal channel reported an error.']],
  ['unknown', ['Unknown', 'The connection failed, but the stage could not be determined.']]
]);

function connectionFailure(stage) {
  const [label, message] = failures.get(stage) || failures.get('unknown');
  return { stage: failures.has(stage) ? stage : 'unknown', label, message };
}

function nativeSshCommand(account, host) {
  const username = account?.username,
    address = host?.address,
    port = host?.port;
  if (
    typeof username !== 'string' ||
    !/^[a-z_][a-z0-9_-]{0,31}$/.test(username) ||
    typeof address !== 'string' ||
    address.length > 253 ||
    !/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(address) ||
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535
  )
    return null;
  return `ssh -p ${port} -- ${username}@${address}`;
}

export { connectionFailure, nativeSshCommand };
