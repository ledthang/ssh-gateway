'use strict';
const path=require('node:path');
const {WebSocket}=require('ws');
const {promiseSSH}=require('./connection');
const MAX_FILE=8*1024*1024;
function validateRemotePath(value) {
  if (typeof value !== 'string' || !value || value.length > 2048 ||
      /[\0\r\n]/.test(value)) throw Object.assign(new Error('Invalid remote path'), { status: 400 });
  return value;
}

function createSftp({DIR,knownHosts,getTarget,exec,sessions,authorized,webAuth,required,safeAudit}){
  const sftpCall = async (identity, fn) => {
    const { conn, t } = await promiseSSH(identity, getTarget, knownHosts, DIR);
    try {
      const sftp = await new Promise((resolve, reject) =>
        conn.sftp((e, session) => e ? reject(e) : resolve(session)));
      const value = await fn(sftp);
      exec('UPDATE hosts SET last_connected=? WHERE id=?', Date.now(), t.host_id);
      return value;
    } finally { conn.end(); }
  };
  const call = (sftp, method, ...args) => new Promise((resolve, reject) =>
    sftp[method](...args, (error, ...values) =>
      error ? reject(error) : resolve(values.length < 2 ? values[0] : values)));

 return async function handleSftp(pathname,body,actor){
    if (!pathname.startsWith('/api/sftp/')) return false;
    const identity = required(body.identity_id,actor), remotePath = validateRemotePath(body.path);
    // Browser file operations use a channel on the exact live terminal transport.
    // Explicitly scoped API-key clients retain their independent SFTP contract.
    let session=null;
    const live=()=>session&&sessions.get(body.session_id)===session&&session.actor.source==='session'&&
        session.actor.sessionHash===actor.sessionHash&&session.identity===identity&&session.channel&&
        session.ws.readyState===WebSocket.OPEN&&authorized(session)&&webAuth.stillActive(actor)&&getTarget(identity);
    if(actor.source==='session'){
      session=sessions.get(body.session_id);
      if(!live())throw Object.assign(new Error('Connected terminal session required'),{status:403});
    }
    const runSftp=async fn=>{
      if(!session)return sftpCall(identity,fn);
      if(!live())throw Object.assign(new Error('Terminal session disconnected'),{status:403});
      if(session.fileBusy)throw Object.assign(new Error('File operation already running'),{status:429});
      session.fileBusy=true;
      let channel,timer;
      try{
        return await Promise.race([
          (async()=>{channel=await new Promise((resolve,reject)=>session.conn.sftp((e,s)=>e?reject(e):resolve(s)));
            if(!live()){channel.end();throw Object.assign(new Error('Terminal session disconnected'),{status:403});}
            const result=await fn(channel);
            if(!live())throw Object.assign(new Error('Terminal session disconnected'),{status:403});
            return result;})(),
          new Promise((_,reject)=>{timer=setTimeout(()=>{try{session.conn.end();}catch{}reject(Object.assign(new Error('File operation timed out'),{status:504}));},30000);})
        ]);
      }finally{clearTimeout(timer);try{channel?.end();}catch{}session.fileBusy=false;}
    };
    const action = pathname.slice('/api/sftp/'.length);
    if (!['list','stat','download','upload','mkdir','rename','remove'].includes(action))
      throw Object.assign(new Error('Unknown SFTP operation'), { status: 404 });
    if (action === 'upload') {
      if (typeof body.data !== 'string' || body.data.length > Math.ceil(MAX_FILE * 4 / 3) + 16 ||
          !/^[A-Za-z0-9+/]*={0,2}$/.test(body.data))
        throw Object.assign(new Error('Invalid upload data'), { status: 400 });
      const bytes = Buffer.from(body.data, 'base64');
      if (bytes.length > MAX_FILE) throw Object.assign(new Error('File size limit exceeded'), { status: 413 });
      await runSftp(sftp => call(sftp, 'writeFile', remotePath, bytes));
      safeAudit('admin', 'sftp.upload', identity);
      return { ok: true, bytes: bytes.length };
    }
    if (action === 'download') {
      const result = await runSftp(async sftp => {
        const attrs = await call(sftp, 'stat', remotePath);
        if (attrs.size > MAX_FILE) throw Object.assign(new Error('File too large for browser transfer'), { status: 413 });
        const data = await call(sftp, 'readFile', remotePath);
        return { filename: path.posix.basename(remotePath), data: data.toString('base64'), bytes: data.length };
      });
      safeAudit('admin', 'sftp.download', identity);
      return result;
    }
    if (action === 'list') return runSftp(async sftp => {
      const values = await call(sftp, 'readdir', remotePath);
      return { path: remotePath, entries: values.map(entry => ({
        name: entry.filename,
        size: entry.attrs?.size || 0,
        mode: entry.attrs?.mode || 0,
        mtime: entry.attrs?.mtime || 0,
        is_dir: !!entry.attrs?.isDirectory?.()
      })).filter(e => e.name !== '.' && e.name !== '..') };
    });
    if (action === 'stat') return runSftp(async sftp => {
      const result = await call(sftp, 'stat', remotePath);
      return { path: remotePath, size: result.size, mode: result.mode,
        is_dir: !!result.isDirectory?.(), mtime: result.mtime };
    });
    if (action === 'rename') {
      const to = validateRemotePath(body.to);
      await runSftp(sftp => call(sftp, 'rename', remotePath, to));
    } else if (action === 'mkdir') {
      await runSftp(sftp => call(sftp, 'mkdir', remotePath));
    } else if (action === 'remove') {
      const isDir = body.is_dir === true;
      await runSftp(sftp => call(sftp, isDir ? 'rmdir' : 'unlink', remotePath));
    }
    safeAudit('admin', 'sftp.' + action, identity);
    return { ok: true };
  }
}
module.exports={createSftp,validateRemotePath};
