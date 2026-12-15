'use strict';
// Local operator recovery. Requires filesystem access to the application's data volume.
// Never accepts passwords as argv, env vars, HTTP parameters, or web API arguments.
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {DatabaseSync}=require('node:sqlite');
const {hashPassword}=require('../src/auth/identity');
const {invalidateDiscordRecovery}=require('../src/approval/recovery');
const dataDir=process.env.DATA_DIR||path.resolve('./data');
const dbPath=path.join(dataDir,'gateway.sqlite');
if(!fs.existsSync(dbPath))throw Error('Database not found; refusing to initialize or overwrite it');
if(process.argv.slice(2).some(a=>a!=='--reset-mfa'))throw Error('Unknown recovery option');
const resetMfa=process.argv.includes('--reset-mfa');
const db=new DatabaseSync(dbPath);
try{
 const admin=db.prepare("SELECT id FROM web_users WHERE username='admin' AND kind='human'").get();
 if(!admin)throw Error('Administrator account not found; no changes made');
 const password=crypto.randomBytes(32).toString('base64url').slice(0,32);
 const hashed=hashPassword(password);
 db.exec('BEGIN IMMEDIATE');
 try{
  db.prepare("UPDATE web_users SET password=?,must_change=1,enabled=1,role='admin' WHERE id=?").run(hashed,admin.id);
  if(resetMfa&&db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='web_mfa'").get()){
   db.prepare('DELETE FROM web_mfa_recovery WHERE user_id=?').run(admin.id);db.prepare('DELETE FROM web_mfa WHERE user_id=?').run(admin.id);
  }
  invalidateDiscordRecovery(db,admin.id);
  db.prepare('DELETE FROM web_sessions WHERE user_id=?').run(admin.id);
  db.prepare("DELETE FROM web_attempts WHERE username='admin'").run();
  db.prepare('UPDATE web_keys SET revoked=1 WHERE user_id=?').run(admin.id);
  const agents=db.prepare('SELECT agent_id FROM web_keys WHERE user_id=? AND agent_id IS NOT NULL').all(admin.id);
  for(const a of agents){
   db.prepare('UPDATE agents SET enabled=0 WHERE id=?').run(a.agent_id);
   db.prepare('UPDATE leases SET revoked=1 WHERE agent_id=?').run(a.agent_id);
   db.prepare('DELETE FROM command_grants WHERE agent_id=?').run(a.agent_id);
   db.prepare("UPDATE grants SET mode='denied',enabled=0 WHERE agent_id=? AND mode='standing'").run(a.agent_id);
   db.prepare("UPDATE jobs SET result_revoked=1,status=CASE WHEN status IN ('pending','queued') THEN 'denied' ELSE status END WHERE agent_id=?").run(a.agent_id);
  }
  db.prepare('INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)').run(Date.now(),'local-operator',resetMfa?'auth.recover.mfa':'auth.recover.password',String(admin.id));
  db.exec('COMMIT');
 }catch(e){db.exec('ROLLBACK');throw e;}
 console.log('Admin password reset successfully.');
 if(resetMfa)console.log('Authenticator and recovery codes cleared. Enroll again using a trusted local session.');
 console.log('Username: admin');
 console.log('Temporary password: '+password);
 console.log('Change this password at the next login. Do not store this output in logs.');
}finally{db.close();}
