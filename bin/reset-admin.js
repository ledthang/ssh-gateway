'use strict';
// Local operator recovery. Requires filesystem access to the application's data volume.
// Never accepts passwords as argv, env vars, HTTP parameters, or web API arguments.
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {DatabaseSync}=require('node:sqlite');
const {hashPassword}=require('../src/auth/identity');
const {invalidateDiscordRecovery}=require('../src/approval/recovery');
const args=process.argv.slice(2);
if(args.length===1&&['--help','-h'].includes(args[0])){
 console.log([
  'Offline account recovery — trusted host operator only',
  '',
  'Usage:',
  '  node bin/reset-admin.js                         Reset built-in admin password',
  '  node bin/reset-admin.js --reset-mfa             Reset admin password and MFA',
  '  node bin/reset-admin.js --reset-mfa --user USER --confirm USER',
  '                                                  Recover a named human account',
  '  node bin/reset-admin.js --help | -h             Show this help',
  '',
  'Options:',
  '  --reset-mfa    Clear authenticator and recovery codes; require new enrollment.',
  '  --user USER    Exact username of an enabled human account.',
  '  --confirm USER Repeat the exact username to confirm named recovery.',
  '',
  'Environment: DATA_DIR (default: ./data). Must contain an existing gateway.sqlite.',
  'Stop every gateway instance using the volume and take an offline backup first.',
  'Recovery revokes sessions, API keys and external approval links.',
  'Protect the one-time temporary password printed to the console.'
 ].join('\n'));
 process.exit(0);
}
const dataDir=process.env.DATA_DIR||path.resolve('./data');
const dbPath=path.join(dataDir,'gateway.sqlite');
if(!fs.existsSync(dbPath))throw Error('Database not found; refusing to initialize or overwrite it');
const legacy=args.length===0||args.length===1&&args[0]==='--reset-mfa';
const named=!legacy&&args.length===5&&args[0]==='--reset-mfa'&&args[1]==='--user'&&args[3]==='--confirm'&&
 /^[a-z][a-z0-9_.-]{2,63}$/.test(args[2])&&args[2]===args[4];
if(!legacy&&!named)throw Error('Use --reset-mfa --user USERNAME --confirm USERNAME with an exact matching account name');
const username=named?args[2]:'admin',resetMfa=args.includes('--reset-mfa');
const db=new DatabaseSync(dbPath);
try{
 const password=crypto.randomBytes(32).toString('base64url').slice(0,32);
 const hashed=hashPassword(password);
 db.exec('BEGIN IMMEDIATE');
 try{
  const admin=db.prepare("SELECT id,role,enabled FROM web_users WHERE username=? AND kind='human'").get(username);
  if(!admin||!['admin','operator'].includes(admin.role)||legacy&&admin.role!=='admin'||named&&!admin.enabled)
   throw Error('Eligible human account not found; no changes made');
  // Named recovery preserves the existing role and enabled state. The legacy
  // bootstrap administrator command may restore an already-admin account.
  db.prepare('UPDATE web_users SET password=?,must_change=1,enabled=? WHERE id=?').run(hashed,named?admin.enabled:1,admin.id);
  if(resetMfa){
   db.prepare('DELETE FROM web_mfa_recovery WHERE user_id=?').run(admin.id);
   db.prepare('DELETE FROM web_mfa WHERE user_id=?').run(admin.id);
   db.exec('CREATE TABLE IF NOT EXISTS web_mfa_reenroll(user_id INTEGER PRIMARY KEY REFERENCES web_users(id) ON DELETE CASCADE)');
   db.prepare('INSERT OR IGNORE INTO web_mfa_reenroll(user_id) VALUES(?)').run(admin.id);
  }
  invalidateDiscordRecovery(db,admin.id);
  db.prepare('DELETE FROM web_sessions WHERE user_id=?').run(admin.id);
  db.prepare('DELETE FROM web_attempts WHERE username=?').run(username);
  db.prepare('UPDATE web_keys SET revoked=1 WHERE user_id=?').run(admin.id);
  const agents=db.prepare('SELECT agent_id FROM web_keys WHERE user_id=? AND agent_id IS NOT NULL').all(admin.id);
  for(const a of agents){
   db.prepare('UPDATE agents SET enabled=0 WHERE id=?').run(a.agent_id);
   db.prepare('UPDATE leases SET revoked=1 WHERE agent_id=?').run(a.agent_id);
   db.prepare('DELETE FROM command_grants WHERE agent_id=?').run(a.agent_id);
   if(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='access_requests'").get())
    db.prepare("UPDATE access_requests SET status='revoked' WHERE agent_id=? AND status='pending'").run(a.agent_id);
   db.prepare("UPDATE grants SET mode='denied',enabled=0 WHERE agent_id=? AND mode='standing'").run(a.agent_id);
   db.prepare("UPDATE jobs SET result_revoked=1,status=CASE WHEN status IN ('pending','queued') THEN 'denied' ELSE status END WHERE agent_id=?").run(a.agent_id);
  }
  db.prepare('INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)').run(Date.now(),'local-operator',resetMfa?'auth.recover.mfa':'auth.recover.password',String(admin.id));
  db.exec('COMMIT');
 }catch(e){db.exec('ROLLBACK');throw e;}
 console.log(named?'Account recovery completed.':'Admin password reset successfully.');
 if(resetMfa)console.log('Authenticator and recovery codes cleared. New authenticator enrollment is required.');
 console.log('Username: '+username);
 console.log('Temporary password: '+password);
 console.log('Change this password at the next login. Do not store this output in logs.');
}finally{db.close();}
