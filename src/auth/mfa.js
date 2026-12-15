'use strict';
const {rollbackAndThrow}=require('../core/storage');
const crypto=require('node:crypto');
const vault=require('../ssh/key-vault');
const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32(bytes){let value=0,bits=0,out='';for(const byte of bytes){value=(value<<8)|byte;bits+=8;while(bits>=5){out+=alphabet[(value>>>(bits-5))&31];bits-=5;}}if(bits)out+=alphabet[(value<<(5-bits))&31];return out;}
function hotp(secret,step,digits=6){const counter=Buffer.alloc(8);counter.writeBigUInt64BE(BigInt(step));const h=crypto.createHmac('sha1',secret).update(counter).digest();const offset=h[h.length-1]&15;return String((h.readUInt32BE(offset)&0x7fffffff)%10**digits).padStart(digits,'0');}
const digest=s=>crypto.createHash('sha256').update(s).digest('hex');
function match(secret,code,last=-1,now=Date.now()){
 if(typeof code!=='string'||!/^\d{6}$/.test(code))return null;
 const current=Math.floor(now/30000),input=Buffer.from(code);
 for(const step of [current,current-1,current+1])if(step>last&&step>=0&&crypto.timingSafeEqual(input,Buffer.from(hotp(secret,step))))return step;
 return null;
}
function install(db,dir,onEnroll=()=>{}){
 db.exec('CREATE TABLE IF NOT EXISTS web_mfa(user_id INTEGER PRIMARY KEY REFERENCES web_users(id) ON DELETE CASCADE, secret BLOB NOT NULL,last_step INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS web_mfa_recovery(user_id INTEGER NOT NULL REFERENCES web_users(id) ON DELETE CASCADE, digest TEXT NOT NULL,PRIMARY KEY(user_id,digest));');
 const enabled=id=>!!db.prepare('SELECT 1 FROM web_mfa WHERE user_id=?').get(id);
 const pending=new Map();
 function start(actor){
  for(const [id,p] of pending)if(p.expires<Date.now()){p.secret.fill(0);pending.delete(id);}
  if(enabled(actor.id))throw Object.assign(Error('Authenticator already configured; use trusted host recovery to replace it'),{status:409});
  const previous=pending.get(actor.id);if(previous)previous.secret.fill(0);
  if(!previous&&pending.size>=100)throw Object.assign(Error('Too many enrollment requests'),{status:429});
  const secret=crypto.randomBytes(20);pending.set(actor.id,{secret,session:actor.sessionHash,expires:Date.now()+300000,attempts:0});
  return {secret:base32(secret),expires_in:300};
 }
 function confirm(actor,code){
  const p=pending.get(actor.id);
  if(!p||p.session!==actor.sessionHash||p.expires<Date.now()||enabled(actor.id))throw Object.assign(Error('Enrollment expired; start again'),{status:409});
  const step=match(p.secret,code);
  if(step===null){
   if(++p.attempts>=5){
    p.secret.fill(0);pending.delete(actor.id);
    throw Object.assign(Error('Enrollment attempts exhausted. Start again.'),{status:409});
   }
   throw Object.assign(Error('Invalid authenticator code'),{status:401});
  }
  const codes=Array.from({length:8},()=>crypto.randomBytes(16).toString('hex'));
  const encrypted=vault.protect(dir,'mfa:'+actor.id,p.secret);
  db.exec('BEGIN IMMEDIATE');
  try{
   db.prepare('INSERT INTO web_mfa(user_id,secret,last_step) VALUES(?,?,?)').run(actor.id,encrypted,step);
   for(const code of codes)db.prepare('INSERT INTO web_mfa_recovery(user_id,digest) VALUES(?,?)').run(actor.id,digest(code));
   db.prepare('DELETE FROM web_sessions WHERE user_id=?').run(actor.id);
   onEnroll(actor.id);
   db.exec('COMMIT');
  }catch(e){rollbackAndThrow(db,e);}
  // Only consume the enrollment challenge after a successful commit.
  // A rolled-back audit/storage write leaves the original session and its
  // bounded challenge available for retry until the existing expiry.
  p.secret.fill(0);pending.delete(actor.id);
  return {recovery_codes:codes};
 }
 function verify(id,code){
  const row=db.prepare('SELECT secret,last_step FROM web_mfa WHERE user_id=?').get(id);if(!row)return true;
  if(typeof code!=='string')return false;
  if(/^[a-f0-9]{32}$/i.test(code))return db.prepare('DELETE FROM web_mfa_recovery WHERE user_id=? AND digest=?').run(id,digest(code.toLowerCase())).changes===1;
  let secret;try{secret=vault.reveal(dir,'mfa:'+id,Buffer.from(row.secret));const step=match(secret,code,row.last_step);return step!==null&&db.prepare('UPDATE web_mfa SET last_step=? WHERE user_id=? AND last_step<?').run(step,id,step).changes===1;}catch{return false;}finally{secret?.fill(0);}
 }
 return {enabled,start,confirm,verify};
}
module.exports={install,base32,hotp,match};
