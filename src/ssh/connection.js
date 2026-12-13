'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {Client}=require('ssh2');
const managed=require('./managed');
const vault=require('./key-vault');
const {snapshot}=require('./trust');
function parseKnownHostKeys(file,host,port){
 let trust;try{trust=snapshot(file,host,port);return trust.keys;}catch{return [];}finally{trust?.cleanup();}
}
function promiseSSH(identity, getTarget, knownHosts, DIR,signal) {
  return new Promise((resolve, reject) => {
    if(signal?.aborted)return reject(Object.assign(Error('SSH access revoked'),{status:403}));
    const t = getTarget(identity);
    if (!t) return reject(Object.assign(new Error('SSH identity or host disabled'), { status: 403 }));
    if (!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(t.address) ||
        !/^[a-z_][a-z0-9_-]{0,31}$/.test(t.username) ||
        !path.isAbsolute(t.key_path)) return reject(new Error('Invalid SSH identity'));
    try{knownHosts=managed.knownHostsFor(DIR,t.key_path,knownHosts);}catch(e){return reject(e);}
    if (!fs.existsSync(knownHosts)) return reject(new Error('Pinned known_hosts is missing'));
    let trust;
    try{trust=snapshot(knownHosts,t.address,t.port);}catch(e){return reject(e);}
    const {keys,algorithms}=trust;trust.cleanup();
    let key;
    try { key = vault.load(DIR,t.key_path); }
    catch { return reject(new Error('Private key is unavailable')); }
    const conn = new Client();
    let settled = false;
    const fail = error => {
      if (!settled) { settled = true;signal?.removeEventListener('abort',abort);conn.end();reject(error); }
    };
    const abort=()=>{fail(Object.assign(Error('SSH access revoked'),{status:403}));try{conn.destroy();}catch{}};
    signal?.addEventListener('abort',abort,{once:true});
    conn.once('error', fail);
    // A peer may close without emitting an error before authentication completes.
    // Settle the handshake so the caller releases its session/operation slot.
    conn.once('close',()=>fail(new Error('SSH connection closed before ready')));
    conn.once('ready', () => {
      if (settled) return conn.end();
      settled = true;signal?.removeEventListener('abort',abort);
      conn.removeListener('error', fail);
      conn.on('error', () => conn.end());
      resolve({ conn, t });
    });
    try {
      conn.connect({
        host: t.address, port: t.port, username: t.username, privateKey: key,
        algorithms:{serverHostKey:algorithms},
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
 const trust=snapshot(known,t.address,t.port);let runtime;
 try{runtime=vault.materialize(DIR,t.key_path);}catch(e){trust.cleanup();throw e;}
 return {cleanup:()=>{try{runtime.cleanup();}finally{trust.cleanup();}},args:['-F','/dev/null','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+trust.file,'-o','HostKeyAlgorithms='+trust.algorithms.join(','),'-o','UpdateHostKeys=no','-o','GlobalKnownHostsFile=/dev/null','-o','IdentitiesOnly=yes','-o','PasswordAuthentication=no','-o','KbdInteractiveAuthentication=no','-o','IdentityAgent=none','-o','ConnectTimeout=8','-i',runtime.file,'-p',String(t.port),'--',t.username+'@'+t.address,command]};
}
module.exports={promiseSSH,parseKnownHostKeys,prepareCommand};
