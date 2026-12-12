'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {spawnSync}=require('node:child_process');
const {Client}=require('ssh2');
const managed=require('./managed');
const vault=require('./key-vault');
function parseKnownHostKeys(knownHostsFile, host, port) {
  // ssh-keygen -F supports hashed known_hosts entries, including [host]:port.
  // We never TOFU / auto-accept unknown host keys.
  const lookup = port === 22 ? host : '[' + host + ']:' + port;
  const result = spawnSync('/usr/bin/ssh-keygen', ['-F', lookup, '-f', knownHostsFile],
    { encoding: 'utf8', timeout: 3000, maxBuffer: 128 * 1024 });
  if (result.status !== 0) return [];
  return result.stdout.split(/\r?\n/).filter(line => line && !line.startsWith('#'))
    .map(line => line.trim().split(/\s+/))
    .filter(parts => parts.length >= 3 && /^(ssh-|ecdsa-|sk-)/.test(parts[1]))
    .map(parts => parts[2]);
}
function promiseSSH(identity, getTarget, knownHosts, DIR) {
  return new Promise((resolve, reject) => {
    const t = getTarget(identity);
    if (!t) return reject(Object.assign(new Error('SSH identity or host disabled'), { status: 403 }));
    if (!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(t.address) ||
        !/^[a-z_][a-z0-9_-]{0,31}$/.test(t.username) ||
        !path.isAbsolute(t.key_path)) return reject(new Error('Invalid SSH identity'));
    const externalKnownHosts=knownHosts;
    try{knownHosts=managed.knownHostsFor(DIR,t.key_path,knownHosts);}catch(e){return reject(e);}
    if (!fs.existsSync(knownHosts)) return reject(new Error('Pinned known_hosts is missing'));
    const keys = parseKnownHostKeys(knownHosts, t.address, t.port);
    if (!keys.length) return reject(new Error('No pinned host key for this destination'));
    let algorithms;
    if(knownHosts!==externalKnownHosts){
      const hostKeyTypes=new Set();
      for(const k of keys){
        const b=Buffer.from(k,'base64');if(b.length<4)continue;
        const n=b.readUInt32BE(0);if(n>b.length-4)continue;
        const type=b.subarray(4,4+n).toString();
        if(type==='ssh-rsa'){hostKeyTypes.add('rsa-sha2-512');hostKeyTypes.add('rsa-sha2-256');}
        else if(/^(ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521))$/.test(type))hostKeyTypes.add(type);
      }
      if(!hostKeyTypes.size)return reject(new Error('Unsupported pinned host key type'));
      algorithms={serverHostKey:[...hostKeyTypes]};
    }
    let key;
    try { key = vault.load(DIR,t.key_path); }
    catch { return reject(new Error('Private key is unavailable')); }
    const conn = new Client();
    let settled = false;
    const fail = error => {
      if (!settled) { settled = true; conn.end(); reject(error); }
    };
    conn.once('error', fail);
    conn.once('ready', () => {
      if (settled) return conn.end();
      settled = true;
      conn.removeListener('error', fail);
      conn.on('error', () => conn.end());
      resolve({ conn, t });
    });
    try {
      conn.connect({
        host: t.address, port: t.port, username: t.username, privateKey: key,
        ...(algorithms?{algorithms}:{}),
        readyTimeout: 8000, keepaliveInterval: 10000, keepaliveCountMax: 2,
        hostVerifier: received => Buffer.isBuffer(received) &&
          keys.some(k => {
            const pinned = Buffer.from(k, 'base64');
            return pinned.length === received.length && crypto.timingSafeEqual(pinned, received);
          })
      });
    } catch (e) { fail(e); } finally { key.fill(0); }
  });
}

function prepareCommand(DIR,t,command){
 const known=managed.knownHostsFor(DIR,t.key_path,process.env.SSH_KNOWN_HOSTS||path.resolve(DIR,'known_hosts'));
 if(!fs.existsSync(known)||!path.isAbsolute(t.key_path)||!fs.existsSync(t.key_path)||!/^[a-z_][a-z0-9_-]{0,31}$/.test(t.username)||!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(t.address))return null;
 const runtime=vault.materialize(DIR,t.key_path);
 return {cleanup:runtime.cleanup,args:['-F','/dev/null','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+known,'-o','GlobalKnownHostsFile=/dev/null','-o','IdentitiesOnly=yes','-o','PasswordAuthentication=no','-o','KbdInteractiveAuthentication=no','-o','IdentityAgent=none','-o','ConnectTimeout=8','-i',runtime.file,'-p',String(t.port),'--',t.username+'@'+t.address,command]};
}
module.exports={promiseSSH,parseKnownHostKeys,prepareCommand};
