'use strict';
const http=require('node:http'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {spawn}=require('node:child_process');
const reviewerSettings=require('./ai-review-settings');
const approval=require('./command-approval');
const discordApproval=require('./discord-approval');
const {DatabaseSync}=require('node:sqlite');
const DIR=process.env.DATA_DIR||'./data',PORT=Number(process.env.PORT||3000),BIND=process.env.BIND||'127.0.0.1';
const MCP_PORT=Number(process.env.MCP_PORT||3001),MCP_BIND=process.env.MCP_BIND||'127.0.0.1';
process.umask(0o077);
fs.mkdirSync(DIR,{recursive:true,mode:0o700});
if(fs.lstatSync(DIR).isSymbolicLink())throw Error('DATA_DIR must not be a symbolic link');
fs.chmodSync(DIR,0o700);
const db=new DatabaseSync(path.join(DIR,'gateway.sqlite'));
fs.chmodSync(path.join(DIR,'gateway.sqlite'),0o600);
db.exec('PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;');
db.exec('CREATE TABLE IF NOT EXISTS hosts(id INTEGER PRIMARY KEY,name TEXT UNIQUE NOT NULL,address TEXT NOT NULL,port INTEGER NOT NULL,enabled INTEGER NOT NULL DEFAULT 0);');
db.exec('CREATE TABLE IF NOT EXISTS identities(id INTEGER PRIMARY KEY,host_id INTEGER NOT NULL REFERENCES hosts(id),username TEXT NOT NULL,key_path TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 0,UNIQUE(host_id,username));');
db.exec('CREATE TABLE IF NOT EXISTS agents(id INTEGER PRIMARY KEY,name TEXT UNIQUE NOT NULL,hash TEXT UNIQUE NOT NULL,enabled INTEGER NOT NULL DEFAULT 1);');
db.exec('CREATE TABLE IF NOT EXISTS grants(agent_id INTEGER REFERENCES agents(id),identity_id INTEGER REFERENCES identities(id),enabled INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(agent_id,identity_id));');
db.exec('CREATE TABLE IF NOT EXISTS leases(id TEXT PRIMARY KEY,agent_id INTEGER,identity_id INTEGER,expires INTEGER,revoked INTEGER DEFAULT 0);');
db.exec('CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,agent_id INTEGER,identity_id INTEGER,command TEXT,status TEXT,created INTEGER,expires INTEGER,stdout TEXT,stderr TEXT,exit_code INTEGER);');
db.exec('CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,ts INTEGER,actor TEXT,action TEXT,target TEXT);');
db.exec('CREATE TABLE IF NOT EXISTS command_grants(agent_id INTEGER,identity_id INTEGER,command_hash TEXT,expires INTEGER,PRIMARY KEY(agent_id,identity_id,command_hash));');
db.exec('CREATE TABLE IF NOT EXISTS command_denials(agent_id INTEGER REFERENCES agents(id),identity_id INTEGER REFERENCES identities(id),command_hash TEXT NOT NULL,PRIMARY KEY(agent_id,identity_id,command_hash));');
db.exec('CREATE TABLE IF NOT EXISTS manual_command_approval(agent_id INTEGER REFERENCES agents(id),identity_id INTEGER REFERENCES identities(id),PRIMARY KEY(agent_id,identity_id));');
db.exec('CREATE INDEX IF NOT EXISTS audit_actor_action_ts ON audit(actor,action,ts);');
// Legacy records intentionally retain NULL lease_id and cannot obtain or reuse approvals.
for(const [table,column] of [['jobs','lease_id'],['command_grants','lease_id']]){
 const cols=db.prepare('PRAGMA table_info('+table+')').all();
 if(!cols.some(c=>c.name===column))db.exec('ALTER TABLE '+table+' ADD COLUMN lease_id TEXT');
}
// One transaction prevents a partial migration from turning legacy grants off.
db.exec('BEGIN IMMEDIATE');
try{
 if(!db.prepare('PRAGMA table_info(grants)').all().some(c=>c.name==='mode')){
  db.exec("ALTER TABLE grants ADD COLUMN mode TEXT NOT NULL DEFAULT 'denied' CHECK(mode IN ('denied','temporary','standing'))");
  db.exec("UPDATE grants SET mode='temporary' WHERE enabled=1");
 }
 if(!db.prepare('PRAGMA table_info(jobs)').all().some(c=>c.name==='access_mode')){
  db.exec("ALTER TABLE jobs ADD COLUMN access_mode TEXT NOT NULL DEFAULT 'temporary' CHECK(access_mode IN ('temporary','standing'))");
  db.exec('ALTER TABLE jobs ADD COLUMN standing_approver INTEGER');
 }
 if(!db.prepare('PRAGMA table_info(jobs)').all().some(c=>c.name==='result_revoked'))
  db.exec('ALTER TABLE jobs ADD COLUMN result_revoked INTEGER NOT NULL DEFAULT 0');
 db.exec('COMMIT');
}catch(e){db.exec('ROLLBACK');throw e;}
db.exec('CREATE INDEX IF NOT EXISTS jobs_lease_id ON jobs(lease_id);');
db.exec('CREATE TABLE IF NOT EXISTS command_reviews(job_id TEXT PRIMARY KEY REFERENCES jobs(id),policy_revision TEXT NOT NULL,settings_revision INTEGER NOT NULL,binding TEXT NOT NULL,classification TEXT NOT NULL,risk_score INTEGER,reason TEXT NOT NULL,auto_approved INTEGER NOT NULL DEFAULT 0)');
db.exec('CREATE TABLE IF NOT EXISTS discord_decisions(job_id TEXT PRIMARY KEY REFERENCES jobs(id),revision INTEGER NOT NULL,user_id INTEGER NOT NULL,discord_id TEXT NOT NULL,channel_id TEXT NOT NULL,binding TEXT NOT NULL)');
db.exec("CREATE TABLE IF NOT EXISTS console_jobs(id TEXT PRIMARY KEY,identity_id INTEGER,command TEXT,status TEXT,created INTEGER,stdout TEXT,stderr TEXT,exit_code INTEGER,completed INTEGER)");
// Replaying an uncertain execution on restart is unsafe: require explicit resubmission.
db.exec("UPDATE jobs SET status='interrupted' WHERE status IN ('queued','running','cancelling');");
db.exec("UPDATE console_jobs SET status='interrupted' WHERE status IN ('queued','running','cancelling');");
const one=(s,...a)=>db.prepare(s).get(...a),many=(s,...a)=>db.prepare(s).all(...a),exec=(s,...a)=>db.prepare(s).run(...a);
const uuid=()=>crypto.randomUUID(),hash=s=>crypto.createHash('sha256').update(s).digest('hex');
const audit=(actor,action,target)=>exec('INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)',Date.now(),actor,action,String(target));
function transaction(work){
 db.exec('BEGIN IMMEDIATE');
 try{const value=work();db.exec('COMMIT');return value;}
 catch(e){db.exec('ROLLBACK');throw e;}
}
const webAuth=require('./auth').install(db,console.log,id=>{clearStanding(id,null);revoke(id,null);},revokeLostAccountAccess);
const reviewer=reviewerSettings.install(db,process.env,undefined,DIR);
db.exec('CREATE INDEX IF NOT EXISTS web_keys_agent_id ON web_keys(agent_id)');
 // Development breaking change: retire all standalone MCP credentials. Keep
 // history, but disable orphan principals and invalidate their execution state.
 transaction(()=>{
  db.exec("UPDATE agents SET enabled=0 WHERE NOT EXISTS (SELECT 1 FROM web_keys k WHERE k.agent_id=agents.id);");
  db.exec("UPDATE leases SET revoked=1 WHERE agent_id IN (SELECT id FROM agents WHERE enabled=0);");
  db.exec("DELETE FROM command_grants WHERE agent_id IN (SELECT id FROM agents WHERE enabled=0);");
  db.exec("UPDATE jobs SET status='denied' WHERE status='pending' AND agent_id IN (SELECT id FROM agents WHERE enabled=0);");
  db.exec('CREATE TABLE IF NOT EXISTS gateway_meta(name TEXT PRIMARY KEY,value TEXT NOT NULL)');
  if(!one("SELECT 1 FROM gateway_meta WHERE name='account-access-v1'")){
   db.exec("UPDATE leases SET revoked=1; DELETE FROM command_grants; UPDATE jobs SET status='denied' WHERE status='pending'; UPDATE grants SET enabled=0,mode='denied' WHERE mode='standing'; INSERT INTO gateway_meta VALUES('account-access-v1','1');");
  }
 });
const managedSSH=require('./managed-ssh');
const managed=managedSSH.install({db,DIR,one,many,exec,audit,webAuth,revokeIdentity:id=>{clearStanding(null,id);revoke(null,id);revokeConsole(id);webFeatures.revokeSessions(id);}});
function constant(a,b){return crypto.timingSafeEqual(Buffer.from(hash(a)),Buffer.from(hash(b)));}
function err(message,status=400){const e=Error(message);e.status=status;throw e;}
function str(s,max=256){if(typeof s!=='string'||!s.trim()||s.length>max)err('Invalid string');return s.trim();}
function num(n,min=1,max=2147483647){if(!Number.isSafeInteger(n)||n<min||n>max)err('Invalid integer');return n;}
function target(agent,identity){
 return one('SELECT i.id,i.username,i.key_path,i.enabled ie,h.address,h.port,h.enabled he,COALESCE(g.enabled,1) ge,COALESCE(g.mode,\'temporary\') mode FROM identities i JOIN hosts h ON h.id=i.host_id LEFT JOIN grants g ON g.identity_id=i.id AND g.agent_id=? WHERE i.id=?',agent,identity);
}
// Use the same live credential check for request admission and the job lifecycle.
function activeAgent(by,value){
 const column=by==='hash'?'k.hash':'a.id';
 return one(`SELECT a.id,a.name,k.user_id FROM agents a
  JOIN web_keys k ON k.agent_id=a.id
  JOIN web_users u ON u.id=k.user_id
  WHERE ${column}=? AND a.enabled=1 AND
   (k.revoked=0 AND k.expires>? AND u.enabled=1 AND u.must_change=0
    AND u.role IN ('admin','operator')
    AND EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(k.scopes) THEN k.scopes ELSE '[]' END)
     WHERE key IS NOT NULL AND typeof(key)='integer' AND value='mcp:call'))`,value,Date.now());
}
function allowed(a,i){
 const principal=activeAgent('id',a);
 const t=principal&&webAuth.hasIdentityPermission(principal.user_id,i)&&target(a,i);
 // Legacy executors see standing as disabled (enabled=0), including after rollback.
 return t&&t.ie===1&&t.he===1&&((t.mode==='temporary'&&t.ge===1)||(t.mode==='standing'&&t.ge===0&&t.username!=='root'))?t:null;
}
function humanAdmin(actor){
 const match=typeof actor==='string'&&/^user:([1-9][0-9]*)$/.exec(actor);
 return match&&one("SELECT id FROM web_users WHERE id=? AND kind='human' AND role='admin' AND enabled=1 AND must_change=0",num(Number(match[1])))?.id;
}
function standingReviewer(a,id){
 // A human cannot approve a request issued by their own linked key.
 return id&&humanAdmin('user:'+id)&&!one('SELECT id FROM web_keys WHERE agent_id=? AND user_id=?',a,id);
}
function validJob(j,t,requireApproval=true){
 if(!t||t.mode!==j.access_mode)return false;
 if(t.mode==='temporary')return leaseValid(j.lease_id,j.agent_id,j.identity_id);
 return t.mode==='standing'&&j.lease_id===null&&(!requireApproval||standingReviewer(j.agent_id,j.standing_approver));
}
function activeLease(a,i){return one('SELECT id,expires FROM leases WHERE agent_id=? AND identity_id=? AND revoked=0 AND expires>? ORDER BY expires DESC LIMIT 1',a,i,Date.now());}
function leased(a,i){return !!activeLease(a,i);}
function leaseValid(id,a,i){return !!one('SELECT id FROM leases WHERE id=? AND agent_id=? AND identity_id=? AND revoked=0 AND expires>?',id,a,i,Date.now());}
const accessRequestModule=require('./access-requests');
// Inbox requests are only for existing temporary grants. Standing access has
// its own one-shot command approval and must never create a temporary request.
const accessRequests=accessRequestModule.install({db,one,many,exec,audit,allowed:(a,i)=>allowed(a,i)?.mode==='temporary'});
const running=new Map();
function terminate(jobId,reason){
 const p=running.get(jobId);if(!p)return;
 p.reason=reason;
 // Kill the local POSIX process group. Does NOT guarantee remote descendants exit.
 try{process.kill(-p.child.pid,'SIGKILL');}
 catch(e){if(e.code!=='ESRCH')try{p.child.kill('SIGKILL');}catch{}}
}
function clearStanding(a,i){
 // Used for credential/scope changes. Explicit re-enrollment is required.
 if(a!==null)exec("UPDATE grants SET enabled=0,mode='denied' WHERE agent_id=? AND mode='standing'",a);
 if(i!==null)exec("UPDATE grants SET enabled=0,mode='denied' WHERE identity_id=? AND mode='standing'",i);
}
function revoke(a=null,i=null){
 // The agent+identity intersection is critical: revoking one grant must
 // never revoke other grants owned by that agent or using that SSH identity.
 let where='',args=[];
 if(a!==null&&i!==null){where='agent_id=? AND identity_id=?';args=[a,i];}
 else if(a!==null){where='agent_id=?';args=[a];}
 else if(i!==null){where='identity_id=?';args=[i];}
 else return;
 accessRequests.revoke(a,i);
 exec('UPDATE leases SET revoked=1 WHERE '+where,...args);
 exec('DELETE FROM command_grants WHERE '+where,...args);
 exec("UPDATE jobs SET result_revoked=1 WHERE access_mode='standing' AND "+where,...args);
 exec("UPDATE jobs SET status='denied' WHERE "+where+" AND status IN ('pending','queued')",...args);
 for(const [jobId,p] of running){
  if((a===null||p.a===a)&&(i===null||p.i===i))terminate(jobId,'revoked');
 }
}
// Losing the shared account grant immediately invalidates execution state
// for that account's keys, without affecting unrelated accounts or identities.
function revokeLostAccountAccess(uid,identity){
 const keys=many('SELECT agent_id FROM web_keys WHERE user_id=? AND agent_id IS NOT NULL',uid);
 const ids=identity===null?many('SELECT id FROM identities').map(i=>i.id):[identity];
 for(const key of keys)for(const id of ids)if(!webAuth.hasIdentityPermission(uid,id)){
  exec("UPDATE grants SET enabled=0,mode='denied' WHERE agent_id=? AND identity_id=? AND mode='standing'",key.agent_id,id);
  exec('UPDATE jobs SET result_revoked=1 WHERE agent_id=? AND identity_id=?',key.agent_id,id);
  revoke(key.agent_id,id);
 }
}
function executionPolicies(){
 const pairs=many(`SELECT DISTINCT k.agent_id,p.identity_id,k.user_id
 FROM web_keys k JOIN web_permissions p ON
 (p.subject_type='user' AND p.subject_id=k.user_id) OR
 (p.subject_type='group' AND EXISTS(SELECT 1 FROM web_members m WHERE m.group_id=p.subject_id AND m.user_id=k.user_id))
 WHERE k.agent_id IS NOT NULL AND k.revoked=0`);
 return pairs.map(p=>{
  const t=target(p.agent_id,p.identity_id);
  return {...p,enabled:t?.ge??0,mode:t?.mode??'denied',approval_mode:manualApproval(p.agent_id,p.identity_id)?'manual':'standard',effective_mode:allowed(p.agent_id,p.identity_id)?.mode??'denied'};
 });
}
function revokeLease(id){
 const lease=one('SELECT * FROM leases WHERE id=?',id);
 if(!lease)return false;
 exec('UPDATE leases SET revoked=1 WHERE id=?',id);
 exec('DELETE FROM command_grants WHERE lease_id=?',id);
 exec("UPDATE jobs SET status='denied' WHERE lease_id=? AND status IN ('pending','queued')",id);
 for(const [jobId,p] of running)if(p.leaseId===id)terminate(jobId,'revoked');
 return true;
}
// Expiring leases terminate ongoing local SSH sessions on a bounded schedule.
const leaseMonitor=setInterval(()=>{
 for(const [jobId,p] of running)if(!validJob(p.job,allowed(p.a,p.i)))terminate(jobId,'revoked');
},1000);
leaseMonitor.unref();
// Resume queued jobs when a worker slot becomes available; expire unapproved requests.
const queueMonitor=setInterval(()=>{
 exec("UPDATE jobs SET status='expired' WHERE status='pending' AND expires<=?",Date.now());
 for(const job of many("SELECT id FROM jobs WHERE status='queued' ORDER BY created LIMIT 4")){
  if(running.size>=4)break;
  void execute(job.id);
 }
},500);
queueMonitor.unref();
// SSH hands this string to the user's shell. Only explicit, bounded read-only
// forms are automatically approved; exact deny rules are not a shell sandbox.
function invalidCommand(command){
 for(let i=0;i<command.length;i++){
  const code=command.charCodeAt(i);
  if(code<32||code===127)return true;
 }
 return false;
}
function hardDenied(agent,identity,command){
 return invalidCommand(command)||!!one('SELECT 1 FROM command_denials WHERE agent_id=? AND identity_id=? AND command_hash=?',agent,identity,hash(command));
}
function manualApproval(agent,identity){
 return !!one('SELECT 1 FROM manual_command_approval WHERE agent_id=? AND identity_id=?',agent,identity);
}
function classify(command,user){
 if(invalidCommand(command))return 'deny';
 if(user==='root')return 'review';
 if(['uptime','free -h','df -h','hostname','id','date'].includes(command))return 'allow';
 if(/^systemctl is-active [A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$/.test(command))return 'allow';
 return 'review';
}

// AI can only classify a deterministic subset of read-only commands for non-root users.
// Anything else needs human review. A model response is never an authorization grant.
function aiCandidate(command,user){return !!approval.candidateShape(command,user);}
function reviewBinding(j,t){
 const principal=activeAgent('id',j.agent_id);
 if(!principal||!t)return null;
 return hash(JSON.stringify([j.id,j.agent_id,principal.user_id,j.identity_id,j.command,j.lease_id,j.access_mode,j.created,j.expires,t.username,t.address,t.port,t.key_path]));
}
async function aiReview(id) {
 try {
  const config=reviewer.settings();
  if(!config.enabled)return;
  const j=one("SELECT * FROM jobs WHERE id=? AND status='pending' AND expires>?",id,Date.now());
  if(!j)return;
  const t=allowed(j.agent_id,j.identity_id);
  if(j.access_mode!=='temporary'||!validJob(j,t)||hardDenied(j.agent_id,j.identity_id,j.command)||manualApproval(j.agent_id,j.identity_id))return;
  const shape=approval.candidateShape(j.command,t.username),binding=reviewBinding(j,t);
  if(!shape||!binding)return;
  const verdict=await reviewer.query(config,[
   {role:'system',content:approval.prompt},
   {role:'user',content:JSON.stringify({operation:shape})}
  ]);
  // Compare exact immutable job/principal/destination snapshot and live policy.
  const queued=transaction(()=>{
   const live=one("SELECT * FROM jobs WHERE id=? AND status='pending' AND expires>?",id,Date.now());
   if(!live)return false;
   const current=allowed(live.agent_id,live.identity_id);
   if(!reviewer.unchanged(config)||live.access_mode!=='temporary'||!validJob(live,current)||hardDenied(live.agent_id,live.identity_id,live.command)||manualApproval(live.agent_id,live.identity_id)||!aiCandidate(live.command,current.username)||reviewBinding(live,current)!==binding)return false;
   const auto=approval.autoAllow(verdict);
   exec('INSERT INTO command_reviews(job_id,policy_revision,settings_revision,binding,classification,risk_score,reason,auto_approved) VALUES(?,?,?,?,?,?,?,?)',id,approval.revision,config.revision,binding,verdict?.classification??'unknown',verdict?.risk_score??null,verdict?.reason??'provider_unavailable',auto?1:0);
   audit('ai-reviewer',auto?'approval.allow':'approval.review',id);
   audit('ai-reviewer','approval.classifier',JSON.stringify({job:id,policy:approval.revision,settings:config.revision,classification:verdict?.classification??'unknown',score:verdict?.risk_score??null,reason:verdict?.reason??'provider_unavailable'}));
   if(!auto)return false;
   return exec("UPDATE jobs SET status='queued' WHERE id=? AND status='pending'",id).changes===1;
  });
  if(queued)void execute(id);
 }catch{}
}

function request(a,i,cmd){
 i=num(i);
 // Validate without normalizing: the stored command, rule and SSH invocation
 // must all use exactly the same bytes.
 str(cmd,4096);
 const t=allowed(a,i),lease=t?.mode==='temporary'?activeLease(a,i):null;
 if(!t||t.mode==='temporary'&&!lease)err('Permission or active lease required',403);
 if(hardDenied(a,i,cmd))err('Command denied by policy',403);
 const manual=t.mode==='standing'||manualApproval(a,i);
 const cached=!manual&&t.username!=='root'&&one('SELECT g.expires FROM command_grants g JOIN leases l ON l.id=g.lease_id WHERE g.agent_id=? AND g.identity_id=? AND g.lease_id=? AND g.command_hash=? AND g.expires>? AND l.revoked=0 AND l.expires>? AND l.agent_id=? AND l.identity_id=? LIMIT 1',a,i,lease.id,hash(cmd),Date.now(),Date.now(),a,i);
 const recent=one("SELECT COUNT(*) AS n FROM audit WHERE actor=? AND action='command.request' AND ts>?",'agent:'+a,Date.now()-60000).n;
 if(recent>=60)err('Agent rate limit exceeded',429);
 const outstanding=one("SELECT COUNT(*) AS n FROM jobs WHERE agent_id=? AND status IN ('pending','queued','running')",a).n;
 if(outstanding>=50)err('Too many outstanding requests for this agent',429);
 const id=uuid(),status=(!manual&&(cached||classify(cmd,t.username)==='allow'))?'queued':'pending';
 transaction(()=>{
  exec('INSERT INTO jobs(id,agent_id,identity_id,command,status,created,expires,lease_id,access_mode) VALUES(?,?,?,?,?,?,?,?,?)',id,a,i,cmd,status,Date.now(),Date.now()+900000,lease?.id??null,t.mode);
  audit('agent:'+a,'command.request',id);
 });
 if(status==='queued')void execute(id);else if(!manual&&aiCandidate(cmd,t.username))void aiReview(id);
 return {job_id:id,status:status==='pending'?'pending_approval':status};
}
async function execute(id){
 if(running.size>=4)return;
 const j=one('SELECT * FROM jobs WHERE id=?',id);if(!j||j.status!=='queued')return;
 const t=allowed(j.agent_id,j.identity_id);
 if(!validJob(j,t)){exec("UPDATE jobs SET status='denied' WHERE id=?",id);return;}
 if(hardDenied(j.agent_id,j.identity_id,j.command)){exec("UPDATE jobs SET status='denied' WHERE id=?",id);return;}
 if(j.expires<=Date.now()){exec("UPDATE jobs SET status='expired' WHERE id=?",id);return;}
 const external=one('SELECT * FROM discord_decisions WHERE job_id=?',id);
 if(external&&(!discord.authorizedDecision(external)||!standingReviewer(j.agent_id,external.user_id)||external.binding!==reviewBinding(j,t))){
  transaction(()=>{exec("UPDATE jobs SET status='pending',standing_approver=NULL WHERE id=?",id);exec('DELETE FROM discord_decisions WHERE job_id=?',id);audit('system','approval.discord.stale',id);});return;
 }
 const review=one('SELECT * FROM command_reviews WHERE job_id=? AND auto_approved=1',id);
 if(review){const config=reviewer.settings();if(!config.enabled||review.settings_revision!==config.revision||review.policy_revision!==approval.revision||review.binding!==reviewBinding(j,t)||manualApproval(j.agent_id,j.identity_id)||!aiCandidate(j.command,t.username)){
  transaction(()=>{exec("UPDATE jobs SET status='pending' WHERE id=?",id);exec("UPDATE command_reviews SET auto_approved=0,reason='policy_changed' WHERE job_id=?",id);audit('ai-reviewer','approval.stale',id);});return;
 }}
 const known=managedSSH.knownHostsFor(DIR,t.key_path,process.env.SSH_KNOWN_HOSTS||path.resolve(DIR,'known_hosts'));
 if(!fs.existsSync(known)||!path.isAbsolute(t.key_path)||!fs.existsSync(t.key_path)||!(/^[a-z_][a-z0-9_-]{0,31}$/.test(t.username))||!(/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(t.address))){
  exec("UPDATE jobs SET status='failed',stderr='SSH configuration invalid or missing' WHERE id=?",id);return;
 }
 const args=['-F','/dev/null','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+known,'-o','GlobalKnownHostsFile=/dev/null','-o','IdentitiesOnly=yes','-o','PasswordAuthentication=no','-o','ConnectTimeout=8','-i',t.key_path,'-p',String(t.port),'--',t.username+'@'+t.address,j.command];
 const child=spawn('/usr/bin/ssh',args,{env:{PATH:'/usr/bin:/bin',HOME:path.resolve(DIR)},stdio:['ignore','pipe','pipe'],detached:true});
 running.set(id,{child,a:j.agent_id,i:j.identity_id,leaseId:j.lease_id,command:j.command,job:j,reason:null});
 exec("UPDATE jobs SET status='running' WHERE id=?",id);
 let out='',errors='';
 child.stdout.on('data',b=>out=(out+b.toString()).slice(0,65536));
 child.stderr.on('data',b=>errors=(errors+b.toString()).slice(0,65536));
 const timeout=setTimeout(()=>terminate(id,'timed_out'),30000);
 const result=await new Promise(resolve=>{child.once('error',e=>resolve({code:null,error:e.message}));child.once('close',(code,signal)=>resolve({code,signal}));});
 clearTimeout(timeout);
 const reason=running.get(id)?.reason;
 running.delete(id);
 const current=one('SELECT status FROM jobs WHERE id=?',id)?.status;
 const status=current==='cancelling'||current==='cancelled'?'cancelled':reason==='timed_out'?'timed_out':
   (reason==='revoked'||!validJob(j,allowed(j.agent_id,j.identity_id))||hardDenied(j.agent_id,j.identity_id,j.command))?'revoked':
   result.code===0?'completed':'failed';
 // Publish terminal status only after audit is persisted.
 audit('system','command.finish',id);
 exec("UPDATE jobs SET status=?,stdout=?,stderr=?,exit_code=? WHERE id=? AND status IN ('running','cancelling')",status,out,(errors+(result.error||'')).slice(0,65536),result.code,id);
}
function cancelJob(id,actor,agentId=null){
 const j=agentId===null?one('SELECT id,status FROM jobs WHERE id=?',id):
   one('SELECT id,status FROM jobs WHERE id=? AND agent_id=?',id,agentId);
 if(!j)err('Job not found',404);
 if(!['queued','pending','running','cancelling'].includes(j.status))return {job_id:id,status:j.status};
 const next=j.status==='running'||j.status==='cancelling'?'cancelling':'cancelled';
 const changed=exec("UPDATE jobs SET status=? WHERE id=? AND status=?",next,id,j.status);
 if(changed.changes){audit(actor,'command.cancel',id);if(next==='cancelling')terminate(id,'cancelled');}
 return {job_id:id,status:changed.changes?next:one('SELECT status FROM jobs WHERE id=?',id).status};
}

const consoleRunning=new Map();
function consoleTarget(identityId){
 return one('SELECT i.id,i.username,i.key_path,h.address,h.port FROM identities i JOIN hosts h ON h.id=i.host_id WHERE i.id=? AND i.enabled=1 AND h.enabled=1',identityId);
}
async function runConsoleCommand(id){
 const j=one('SELECT * FROM console_jobs WHERE id=?',id);
 if(!j || j.status!=='queued')return;
 const t=consoleTarget(j.identity_id);
 if(!t){exec("UPDATE console_jobs SET status='denied',completed=? WHERE id=?",Date.now(),id);return;}
 const known=managedSSH.knownHostsFor(DIR,t.key_path,process.env.SSH_KNOWN_HOSTS||path.resolve(DIR,'known_hosts'));
 if(!fs.existsSync(known)||!path.isAbsolute(t.key_path)||!fs.existsSync(t.key_path)||!/^[a-z_][a-z0-9_-]{0,31}$/.test(t.username)||!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(t.address)){
  exec("UPDATE console_jobs SET status='failed',stderr=?,completed=? WHERE id=?",'Invalid SSH credentials or host key configuration',Date.now(),id);return;
 }
 const args=['-F','/dev/null','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
  '-o','UserKnownHostsFile='+known,'-o','GlobalKnownHostsFile=/dev/null','-o','IdentitiesOnly=yes','-o','PasswordAuthentication=no',
  '-o','ConnectTimeout=8','-i',t.key_path,'-p',String(t.port),'--',t.username+'@'+t.address,j.command];
 const child=spawn('/usr/bin/ssh',args,{env:{PATH:'/usr/bin:/bin',HOME:path.resolve(DIR)},stdio:['ignore','pipe','pipe'],detached:true});
 consoleRunning.set(id,child);
 exec("UPDATE console_jobs SET status='running' WHERE id=?",id);
 let stdout='',stderr='',reason=null;
 const append=(old,b)=>(old+b.toString()).slice(0,65536);
 child.stdout.on('data',b=>{stdout=append(stdout,b);exec('UPDATE console_jobs SET stdout=? WHERE id=?',stdout,id);});
 child.stderr.on('data',b=>{stderr=append(stderr,b);exec('UPDATE console_jobs SET stderr=? WHERE id=?',stderr,id);});
 const timeout=setTimeout(()=>{reason='timed_out';try{process.kill(-child.pid,'SIGKILL')}catch{}},30000);
 const result=await new Promise(resolve=>{
  child.once('error',e=>resolve({code:null,error:e.message}));
  child.once('close',(code,signal)=>resolve({code,signal}));
 });
 clearTimeout(timeout);
 consoleRunning.delete(id);
 const previous=one('SELECT status FROM console_jobs WHERE id=?',id)?.status;
 const status=previous==='cancelling'?'cancelled':reason==='timed_out'?'timed_out':
  !consoleTarget(j.identity_id)?'revoked':result.code===0?'completed':'failed';
 audit('admin','console.finish',id);
 exec("UPDATE console_jobs SET status=?,stdout=?,stderr=?,exit_code=?,completed=? WHERE id=?",
  status,stdout,(stderr+(result.error||'')).slice(0,65536),result.code,Date.now(),id);
}
function cancelConsole(id){
 const j=one('SELECT * FROM console_jobs WHERE id=?',id);
 if(!j)err('Console job not found',404);
 if(!['queued','running','cancelling'].includes(j.status))return{job_id:id,status:j.status};
 if(j.status==='queued')exec("UPDATE console_jobs SET status='cancelled',completed=? WHERE id=?",Date.now(),id);
 else{
  exec("UPDATE console_jobs SET status='cancelling' WHERE id=?",id);
  const child=consoleRunning.get(id);
  if(child)try{process.kill(-child.pid,'SIGKILL')}catch{}
 }
 audit('admin','console.cancel',id);
 return {job_id:id,status:j.status==='queued'?'cancelled':'cancelling'};
}
function revokeConsole(identityId=null){
 for(const [id,child] of consoleRunning){
  const job=one('SELECT identity_id FROM console_jobs WHERE id=?',id);
  if(identityId!==null&&job?.identity_id!==identityId)continue;
  exec("UPDATE console_jobs SET status='cancelling' WHERE id=?",id);
  try{process.kill(-child.pid,'SIGKILL')}catch{}
 }
}

function adminAPI(method,route,d,actor='admin',source=null){
 if(method==='POST'&&route==='/api/console/execute'){
  const identity=num(d.identity_id),command=str(d.command,4096);
  if(!consoleTarget(identity))err('Host or SSH identity disabled',403);
  const count=one("SELECT COUNT(*) n FROM console_jobs WHERE status IN ('queued','running','cancelling')").n;
  if(count>=4)err('Too many simultaneous console jobs',429);
  const id=uuid();
  exec("INSERT INTO console_jobs(id,identity_id,command,status,created) VALUES (?,?,?,'queued',?)",id,identity,command,Date.now());
  audit('admin','console.request',id);
  void runConsoleCommand(id);
  return{job_id:id,status:'queued'};
 }
 if(method==='POST'&&route==='/api/console/cancel')return cancelConsole(str(d.job_id,80));
 if(method==='GET'&&route.startsWith('/api/console/jobs/')){
  const id=str(route.slice('/api/console/jobs/'.length),80);
  const j=one('SELECT id,status,stdout,stderr,exit_code,created,completed FROM console_jobs WHERE id=?',id);
  if(!j)err('Console job not found',404);
  return j;
 }
 if(method==='GET'&&route==='/api/state')return {
  hosts:many('SELECT * FROM hosts'),identities:many('SELECT id,host_id,username,enabled FROM identities'),
  agents:many('SELECT a.id,a.name,a.enabled,k.id key_id,k.user_id,k.name key_name,k.expires key_expires,k.revoked key_revoked,u.username owner_name FROM agents a JOIN web_keys k ON k.agent_id=a.id JOIN web_users u ON u.id=k.user_id'),grants:executionPolicies(),
  leases:many('SELECT * FROM leases WHERE revoked=0 AND expires>?',Date.now()),
  jobs:many('SELECT j.id,j.agent_id,j.identity_id,j.command,j.status,j.created,j.expires,j.exit_code,j.access_mode,r.classification,r.risk_score,r.reason review_reason,r.policy_revision FROM jobs j LEFT JOIN command_reviews r ON r.job_id=j.id ORDER BY j.created DESC LIMIT 100'),
  audit:many('SELECT * FROM audit ORDER BY id DESC LIMIT 100'),managed_ssh:managed.metadata()};
 if(method!=='POST')err('Not found',404);
 if(route==='/api/jobs/cancel')return cancelJob(str(d.job_id,80),'admin');
 if(route==='/api/hosts'){
  const address=str(d.address,253);if(!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(address))err('Invalid host address');
  const folder=String(d.folder||'').trim();if(folder.length>80||/[\0\r\n]/.test(folder))err('Invalid folder name');
  const r=exec('INSERT INTO hosts(name,address,port,folder) VALUES(?,?,?,?)',str(d.name,64),address,num(d.port||22,1,65535),folder);audit('admin','host.create',r.lastInsertRowid);return {id:Number(r.lastInsertRowid)};
 }
 if(route==='/api/identities'){
  const user=str(d.username,32),key=str(d.key_path,2048);managed.ensureLegacyPath(key);
  if(!/^[a-z_][a-z0-9_-]{0,31}$/.test(user)||!path.isAbsolute(key))err('Invalid SSH identity');
  const r=exec('INSERT INTO identities(host_id,username,key_path) VALUES(?,?,?)',num(d.host_id),user,key);audit('admin','identity.create',r.lastInsertRowid);return{id:Number(r.lastInsertRowid)};
 }
 if(route==='/api/grants'){
  const a=num(d.agent_id),i=num(d.identity_id);
  const mode=d.mode===undefined?(d.enabled===true?'temporary':'denied'):d.mode;
  if(!['denied','temporary','standing'].includes(mode)||d.mode!==undefined&&d.enabled!==undefined)err('Invalid access mode');
  const prior=target(a,i);
  if(!prior||!one('SELECT id FROM agents WHERE id=?',a))err('API key or SSH account not found',404);
  const principal=activeAgent('id',a);
  if(mode!=='denied'&&(!principal||!webAuth.hasIdentityPermission(principal.user_id,i)))err('Grant SSH access to the owning account first',403);
  if(mode==='standing'){
   if(!humanAdmin(actor))err('Human administrator session required',403);
   if(prior.username==='root')err('Root requires a temporary lease',403);
   if(!activeAgent('id',a)||!prior.ie||!prior.he)err('Agent, host and SSH identity must be active',403);
  }
  exec('INSERT INTO grants(agent_id,identity_id,enabled,mode) VALUES(?,?,?,?) ON CONFLICT(agent_id,identity_id) DO UPDATE SET enabled=excluded.enabled,mode=excluded.mode',a,i,mode==='temporary'?1:0,mode);
  if(prior.mode!==mode||mode==='denied')revoke(a,i);
  audit(actor,'grant.change',a+':'+i+':'+mode);return{ok:true,mode};
 }
 if(route==='/api/toggle'){
  const table={host:'hosts',identity:'identities',agent:'agents'}[d.type];if(!table)err('Invalid type');
  const id=num(d.id),on=d.enabled===true?1:0;
  if(d.type==='agent')err('Manage the owning API key instead',404);
   if(d.type==='identity'&&on)managed.assertEnable(id);
  if(!one('SELECT id FROM '+table+' WHERE id=?',id))err('Not found',404);
  exec('UPDATE '+table+' SET enabled=? WHERE id=?',on,id);
  if(!on&&d.type==='host')for(const i of many('SELECT id FROM identities WHERE host_id=?',id)){clearStanding(null,i.id);revoke(null,i.id);revokeConsole(i.id);}
  if(!on&&d.type==='identity'){clearStanding(null,id);revoke(null,id);revokeConsole(id);}
  if(!on&&d.type==='agent'){clearStanding(id,null);revoke(id,null);}
  audit('admin','toggle.'+d.type,id);return{ok:true};
 }
 if(route==='/api/leases'){
  const a=num(d.agent_id),i=num(d.identity_id),mins=num(d.minutes,1,240);
  if(allowed(a,i)?.mode!=='temporary')err('Temporary grant required',403);
  const id=uuid(),expires=Date.now()+mins*60000;
  exec('INSERT INTO leases(id,agent_id,identity_id,expires) VALUES(?,?,?,?)',id,a,i,expires);
  audit('admin','lease.create',id);return{id,expires};
 }
 if(route==='/api/leases/revoke'){
  const id=str(d.id,80),l=one('SELECT * FROM leases WHERE id=?',id);if(!l)err('Lease missing',404);
  exec('UPDATE leases SET revoked=1 WHERE id=?',id);
  revokeLease(id);
  audit('admin','lease.revoke',id);return{ok:true};
 }
 if(route==='/api/command-policy/mode'){
  const a=num(d.agent_id),i=num(d.identity_id);
  if(!['manual','standard'].includes(d.mode))err('Invalid approval mode');
  if(!allowed(a,i))err('Account access required',403);
  const manual=d.mode==='manual';
  if(manualApproval(a,i)!==manual)transaction(()=>{
   if(manual)exec('INSERT INTO manual_command_approval(agent_id,identity_id) VALUES(?,?)',a,i);
   else exec('DELETE FROM manual_command_approval WHERE agent_id=? AND identity_id=?',a,i);
   audit(actor,'policy.mode.'+d.mode,a+':'+i);
   revoke(a,i);
  });
  return{ok:true,approval_mode:d.mode};
 }
 if(route==='/api/command-policy/deny'){
  const a=num(d.agent_id),i=num(d.identity_id),command=d.command;
  str(command,4096);
  if(invalidCommand(command)||typeof d.enabled!=='boolean')err('Invalid command policy');
  if(!allowed(a,i))err('Account access required',403);
  const digest=hash(command);
  const outstanding=d.enabled?many("SELECT id FROM jobs WHERE agent_id=? AND identity_id=? AND command=? AND status IN ('pending','queued')",a,i,command):[];
  transaction(()=>{
   if(d.enabled){
    exec('INSERT OR IGNORE INTO command_denials(agent_id,identity_id,command_hash) VALUES(?,?,?)',a,i,digest);
    exec("UPDATE jobs SET result_revoked=1 WHERE access_mode='standing' AND agent_id=? AND identity_id=? AND command=?",a,i,command);
   }else exec('DELETE FROM command_denials WHERE agent_id=? AND identity_id=? AND command_hash=?',a,i,digest);
   exec('DELETE FROM command_grants WHERE agent_id=? AND identity_id=? AND command_hash=?',a,i,digest);
   for(const j of outstanding)exec("UPDATE jobs SET status='denied' WHERE id=? AND status IN ('pending','queued')",j.id);
   audit(actor,d.enabled?'policy.deny.add':'policy.deny.remove',a+':'+i);
  });
  if(d.enabled)for(const [id,p] of running)if(p.a===a&&p.i===i&&p.command===command)terminate(id,'revoked');
  return{ok:true};
 }
 if(route==='/api/approvals'){
  const id=str(d.job_id,80),j=one("SELECT * FROM jobs WHERE id=? AND status='pending'",id);if(!j)err('Pending request not found',404);
  if(j.expires<=Date.now())err('Approval expired',409);
  const t=allowed(j.agent_id,j.identity_id),status=d.approve===true?'queued':'denied';
  if(status==='queued'&&!validJob(j,t,false))err('Access revoked',403);
  if(status==='queued'&&hardDenied(j.agent_id,j.identity_id,j.command))err('Command denied by policy',403);
  let approver=null;
  if(status==='queued'&&j.access_mode==='standing'){
   if(d.minutes!==undefined)err('Standing access approvals are one-shot');
   approver=humanAdmin(actor);
   if(!standingReviewer(j.agent_id,approver))err('A distinct human administrator must approve the command',403);
  }
  transaction(()=>{
   const changed=exec("UPDATE jobs SET status=?,standing_approver=? WHERE id=? AND status='pending' AND expires>?",status,approver,id,Date.now());
   if(changed.changes!==1)err('Pending request not found or expired',409);
   if(status==='queued'&&d.minutes!==undefined){
    if(t.username==='root')err('Root approvals are one-shot');
    if(manualApproval(j.agent_id,j.identity_id))err('Manual policy requires a separate approval for each job',409);
    const minutes=num(d.minutes,1,240);
    exec('INSERT INTO command_grants(agent_id,identity_id,command_hash,expires,lease_id) VALUES(?,?,?,?,?) ON CONFLICT(agent_id,identity_id,command_hash) DO UPDATE SET expires=excluded.expires,lease_id=excluded.lease_id',j.agent_id,j.identity_id,hash(j.command),Math.min(Date.now()+minutes*60000,one('SELECT expires FROM leases WHERE id=?',j.lease_id).expires),j.lease_id);
   }
   audit(actor,'approval.'+status,id);
   if(source){
    if(status==='queued')exec('INSERT INTO discord_decisions(job_id,revision,user_id,discord_id,channel_id,binding) VALUES(?,?,?,?,?,?)',id,source.revision,source.user_id,source.discord_id,source.channel_id,source.binding);
    audit(actor,'approval.discord',JSON.stringify({job:id,decision:status,discord_id:source.discord_id,channel_id:source.channel_id}));
   }
  });
  if(status==='queued')void execute(id);return{status};
 }
 err('Not found',404);
}
const defs=[
 ['list_hosts','List identities granted to this agent',{type:'object',properties:{}}],
 ['get_access_status','Check access mode and current lease',{type:'object',properties:{identity_id:{type:'integer'}},required:['identity_id']}],
 ['request_access','Ask a human to review temporary access for an already granted SSH identity. Does not create a lease.',{type:'object',additionalProperties:false,properties:{identity_id:{type:'integer',minimum:1},minutes:{type:'integer',minimum:1,maximum:240},purpose:{type:'string',enum:accessRequestModule.purposes}},required:['identity_id','minutes','purpose']}],
 ['get_access_request','Check the status of your access request. Reviewed does not grant access.',{type:'object',additionalProperties:false,properties:{request_id:{type:'string',format:'uuid'}},required:['request_id']}],
 ['execute','Run a command or request approval',{type:'object',properties:{identity_id:{type:'integer'},command:{type:'string'}},required:['identity_id','command']}],
 ['execute_batch','Run up to 10 commands',{type:'object',properties:{identity_id:{type:'integer'},commands:{type:'array',items:{type:'string'}}},required:['identity_id','commands']}],
 ['cancel_job','Cancel a queued, pending, or running command owned by this agent',{type:'object',properties:{job_id:{type:'string'}},required:['job_id']}],
 ['get_job','Check execution results',{type:'object',properties:{job_id:{type:'string'}},required:['job_id']}],
 ['get_approval_status','Check approval status',{type:'object',properties:{job_id:{type:'string'}},required:['job_id']}]
].map(([name,description,inputSchema])=>({name,description,inputSchema}));
function tool(a,name,args){
 if(name==='list_hosts')return many('SELECT h.name host,i.username,i.id identity_id FROM identities i JOIN hosts h ON h.id=i.host_id').filter(i=>allowed(a.id,i.identity_id));
 if(name==='get_access_status'){
  const i=num(args.identity_id),t=allowed(a.id,i),lease=t?.mode==='temporary'?activeLease(a.id,i):null;
  return {allowed:!!t,mode:t?.mode??'denied',active_lease:!!lease,lease_expires:lease?.expires??null,human_approval_each_time:!!t&&(t.mode==='standing'||t.username==='root'||manualApproval(a.id,i))};
 }
 if(name==='request_access')return accessRequests.submit(a.id,args);
 if(name==='get_access_request')return accessRequests.lookup(a.id,args);
 if(name==='execute')return request(a.id,args.identity_id,args.command);
 if(name==='execute_batch'){
  if(!Array.isArray(args.commands)||!args.commands.length||args.commands.length>10)err('Batch size must be 1-10');
  if(allowed(a.id,num(args.identity_id))?.mode==='standing')err('Standing access accepts one command per request',403);
  return args.commands.map(c=>request(a.id,args.identity_id,c));
 }
 if(name==='cancel_job')return cancelJob(str(args.job_id,80),'agent:'+a.id,a.id);
 if(name==='get_job'||name==='get_approval_status'){
  const j=one('SELECT id,status,stdout,stderr,exit_code,identity_id,access_mode,result_revoked FROM jobs WHERE id=? AND agent_id=?',str(args.job_id,80),a.id);
  if(!j)err('Job not found',404);
  const redact=!!j.result_revoked||!allowed(a.id,j.identity_id)||(j.access_mode==='standing'&&(j.status==='revoked'||allowed(a.id,j.identity_id)?.mode!=='standing'));
  const {id,status,stdout,stderr,exit_code}=j;
  return {id,status,stdout:redact?null:stdout,stderr:redact?null:stderr,exit_code:redact?null:exit_code};
 }
 err('Tool not found',404);
}
async function read(req){let s='';for await(const b of req){s+=b;if(s.length>65536)err('Payload too large',413);}try{return s?JSON.parse(s):{}}catch{err('Invalid JSON');}}
async function readWithLimit(req,limit){let raw='';for await(const chunk of req){raw+=chunk;if(Buffer.byteLength(raw)>limit)err('Payload too large',413);}try{return raw?JSON.parse(raw):{}}catch{err('Invalid JSON',400);}}
function send(res,status,obj){res.writeHead(status,{'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff'});res.end(JSON.stringify(obj));}
const LOGIN_UI=fs.readFileSync(path.join(__dirname,'login.html'),'utf8');
const ADMIN_UI=fs.readFileSync(path.join(__dirname,'ui.html'),'utf8');
const APP_UI=fs.readFileSync(path.join(__dirname,'app.html'),'utf8');
let webFeatures;
const publicAssets={
 '/web-login.js':path.join(__dirname,'web-login.js'),
 '/ui.css':path.join(__dirname,'ui.css'),
 '/favicon.svg':path.join(__dirname,'favicon.svg'),
 '/ui-common.js':path.join(__dirname,'ui-common.js'),
 '/vendor/xterm.js':require.resolve('@xterm/xterm/lib/xterm.js'),
 '/vendor/xterm.css':require.resolve('@xterm/xterm/css/xterm.css'),
 '/vendor/fit.js':require.resolve('@xterm/addon-fit/lib/addon-fit.js')
};
// Independent listener: never dispatch Web assets, API, cookies or PTY upgrades here.
const mcpServer=http.createServer(async(req,res)=>{
 try{
  const pathname=new URL(req.url,'http://localhost').pathname;
  if(pathname==='/healthz'&&req.method==='GET')return send(res,200,{ok:true});
  if(pathname!=='/mcp')return send(res,404,{error:'Not found'});
  if(req.method!=='POST')return send(res,405,{error:'POST required'});
  if(!webAuth.sameOrigin(req))return send(res,403,{error:'Cross-origin request rejected'});
  // Only account-owned scoped API keys authenticate to MCP.
  const token=(req.headers.authorization||'').match(/^Bearer (\S+)$/)?.[1];
  if(!token||!/^sgk_[A-Za-z0-9_-]{20,}$/.test(token))return send(res,401,{error:'MCP API key required'});
  const tokenHash=hash(token);
  if(!activeAgent('hash',tokenHash))return send(res,401,{error:'MCP API key required'});
  const data=await readWithLimit(req,65536);
  const agent=activeAgent('hash',tokenHash);
  if(!agent)return send(res,401,{error:'MCP API key required'});
   if(data.method==='notifications/initialized'){res.writeHead(202);return res.end();}
   if(!['initialize','ping','tools/list','tools/call'].includes(data.method))return send(res,200,{jsonrpc:'2.0',id:data.id,error:{code:-32601,message:'Method not found'}});
   let result;
   if(data.method==='initialize')result={protocolVersion:'2025-03-26',serverInfo:{name:'ssh-gateway-mcp',version:'0.3.0'},capabilities:{tools:{}}};
   else if(data.method==='tools/list')result={tools:defs};
   else if(data.method==='ping')result={};
   else try{result={content:[{type:'text',text:JSON.stringify(tool(agent,data.params?.name,data.params?.arguments||{}))}]};}
   catch(e){result={content:[{type:'text',text:JSON.stringify({error:e.message})}],isError:true};}
   return send(res,200,{jsonrpc:'2.0',id:data.id,result});
 }catch(e){
  if(!res.headersSent)send(res,e.status||500,{error:e.status?e.message:'Internal server error'});
  if(!e.status)console.error('MCP request failed:',e);
 }
});
mcpServer.on('upgrade',(_req,socket)=>socket.destroy());
const server=http.createServer(async(req,res)=>{
 try {
  const url=new URL(req.url,'http://localhost'),pathname=url.pathname;
  if(pathname==='/healthz')return send(res,200,{ok:true});
  if(req.method==='GET'&&publicAssets[pathname]){
   res.writeHead(200,{'content-type':pathname.endsWith('.svg')?'image/svg+xml':pathname.endsWith('.css')?'text/css':'application/javascript',
    'x-content-type-options':'nosniff','cache-control':['/web-login.js','/ui.css','/ui-common.js'].includes(pathname)?'no-store':'public,max-age=3600'});
   return fs.createReadStream(publicAssets[pathname]).pipe(res);
  }
  if(req.method==='GET'&&['/','/admin','/login'].includes(pathname)){
   const browser=webAuth.authenticate(req),signedIn=browser?.source==='session'&&!browser.must_change;
   const next=url.searchParams.get('next')==='/admin'?'/admin':'/';
   if(pathname!=='/login'&&!signedIn){
    res.writeHead(303,{location:'/login?next='+encodeURIComponent(pathname),'cache-control':'no-store'});return res.end();
   }
   if(pathname==='/login'&&signedIn){
    res.writeHead(303,{location:next,'cache-control':'no-store'});return res.end();
   }
   if(pathname==='/admin'&&browser.role!=='admin'){
    res.writeHead(303,{location:'/','cache-control':'no-store'});return res.end();
   }
   res.writeHead(200,{'content-type':'text/html; charset=utf-8','cache-control':'no-store','x-frame-options':'DENY',
    'content-security-policy':"default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"});
   return res.end((pathname==='/login'?LOGIN_UI:pathname==='/'?APP_UI:ADMIN_UI).replaceAll('__APP_VERSION__',require('./package.json').version));
  }
  if(!pathname.startsWith('/api/'))return send(res,404,{error:'Not found'});
  if(req.method!=='GET'&&req.method!=='POST')return send(res,405,{error:'Method not allowed'});
  if(req.method==='POST'&&!webAuth.sameOrigin(req))return send(res,403,{error:'Cross-origin request rejected'});
  if(pathname==='/api/auth/login'){
   if(req.method!=='POST')return send(res,405,{error:'POST required'});
   const data=await readWithLimit(req,4096);
   const outcome=webAuth.login(req,res,data);
   audit('user:'+outcome.user.id,'web.login',outcome.user.username);
   return send(res,200,outcome);
  }
  let actor=webAuth.authenticate(req);

  if(!actor)return send(res,401,{error:'Login required'});
  if(req.method==='POST'&&pathname!=='/api/auth/login'&&!webAuth.csrf(actor,req))return send(res,403,{error:'Invalid CSRF token'});
  const data=req.method==='POST'?await readWithLimit(req,pathname==='/api/sftp/upload'?12*1024*1024:65536):{};
  if(req.method==='POST'){
   const current=webAuth.authenticate(req);
   if(!current||!webAuth.stillActive(current))return send(res,401,{error:'Session or API key expired'});
   if(!webAuth.csrf(current,req))return send(res,403,{error:'Invalid CSRF token'});
   actor=current;
  }
  if(pathname==='/api/auth/logout'){webFeatures.revokeUserSessions(actor.id);audit('user:'+actor.id,'web.logout',actor.id);return send(res,200,webAuth.logout(res,actor));}
  if(pathname==='/api/auth/me')return send(res,200,webAuth.read(actor,pathname));
  if(pathname==='/api/auth/session'&&req.method==='GET')return send(res,200,webAuth.rotateCsrf(actor));
  if(pathname==='/api/auth/password'){if(req.method!=='POST')return send(res,405,{error:'POST required'});const result=webAuth.api(actor,pathname,data);audit('user:'+actor.id,'web.password.change',actor.id);return send(res,200,result);}
  if(pathname==='/api/settings/discord'||pathname==='/api/settings/discord/test'){
   if(actor.source!=='session'||actor.kind!=='human'||actor.role!=='admin'||!webAuth.stillActive(actor)||!webAuth.scope(actor,'agents:manage'))return send(res,403,{error:'Human administrator session required'});
   if(req.method==='GET'&&pathname==='/api/settings/discord')return send(res,200,discord.summary());
   if(req.method!=='POST')return send(res,405,{error:'POST required'});
   if(pathname.endsWith('/test')){
    if(data.revision!==discord.summary().revision)return send(res,409,{error:'Discord settings changed'});
    const result=await discord.test();
    if(!webAuth.stillActive(actor)||data.revision!==discord.summary().revision)return send(res,409,{error:'Session or settings changed'});
    audit('user:'+actor.id,'discord.connection.'+(result.ok?'passed':'failed'),'discord');return send(res,200,result);
   }
   transaction(()=>{discord.save(data);audit('user:'+actor.id,'discord.settings.update','discord');});discord.changed();return send(res,200,discord.summary());
  }
  if(pathname==='/api/settings/reviewer'||pathname==='/api/settings/reviewer/test'){
   const current=actor.source==='session'?webAuth.authenticate(req):null;
   if(current?.source!=='session'||current.kind!=='human'||current.role!=='admin'||!webAuth.scope(current,'agents:manage')||
    (req.method==='POST'&&!webAuth.csrf(current,req)))return send(res,403,{error:'Human administrator session required'});
   if(req.method==='GET'&&pathname==='/api/settings/reviewer')return send(res,200,reviewer.summary());
   if(req.method!=='POST')return send(res,405,{error:'POST required'});
   if(pathname==='/api/settings/reviewer/test'){
    const revision=reviewer.summary().revision;
    if(data.revision!==revision)return send(res,409,{error:'Settings changed. Refresh before testing.'});
    const result=await reviewer.test();
    const after=webAuth.authenticate(req);
    if(!after||after.source!=='session'||after.id!==current.id||after.role!=='admin'||!webAuth.stillActive(after))return send(res,403,{error:'Administrator session expired'});
    if(reviewer.summary().revision!==revision)return send(res,409,{error:'Settings changed during test. Refresh before testing.'});
    audit('user:'+current.id,'reviewer.connection.'+(result.ok?'passed':'failed'),'reviewer');
    return send(res,200,result);
   }
   const settings=transaction(()=>{
    const saved=reviewer.save(data);
    audit('user:'+current.id,'reviewer.settings.update','reviewer');
    return saved;
   });
   return send(res,200,settings);
  }
  if(pathname.startsWith('/api/users')||pathname.startsWith('/api/groups')||pathname.startsWith('/api/keys')){
   const result=req.method==='GET'?webAuth.read(actor,pathname+url.search):webAuth.api(actor,pathname,data);
   if(req.method==='POST')audit('user:'+actor.id,'web.identity.'+pathname.slice(5),data.id??data.user_id??data.username??'');
   // Disabling an account or changing its privileges disconnects live SSH sessions.
   if(req.method==='POST'&&['/api/users/update','/api/users/reset'].includes(pathname))webFeatures.revokeUserSessions(data.id);
   if(req.method==='POST'&&['/api/users/grant','/api/groups/member'].includes(pathname))webFeatures.revokeUserSessions(null);
   return send(res,200,result);
  }
  const scope=pathname.startsWith('/api/sftp/')?(pathname==='/api/sftp/list'||pathname==='/api/sftp/stat'||pathname==='/api/sftp/download'?'sftp:read':'sftp:write'):
    pathname.startsWith('/api/terminal/')?'ssh:connect':
    pathname.startsWith('/api/console/')?'ssh:connect':
    pathname==='/api/state'?'web:read':
    pathname.startsWith('/api/agents')||pathname.startsWith('/api/leases')||pathname.startsWith('/api/grants')||pathname.startsWith('/api/approvals')||pathname.startsWith('/api/command-policy/')||pathname==='/api/access-requests'||pathname==='/api/jobs/cancel'?'agents:manage':
    'hosts:manage';
  if(!webAuth.scope(actor,scope))return send(res,403,{error:'Permission denied'});
  if(req.method==='GET'&&pathname==='/api/access-requests'){
   if(actor.source!=='session'||actor.kind!=='human'||actor.role!=='admin'||!webAuth.stillActive(actor))
    return send(res,403,{error:'Human administrator session required'});
   return send(res,200,accessRequests.list());
  }
  if(req.method==='POST'&&(pathname==='/api/approvals'||pathname==='/api/access-requests'||['/api/command-policy/deny','/api/command-policy/mode'].includes(pathname)||pathname==='/api/grants'&&data.mode==='standing')){
   // Approvals must come from a current human browser session, never an API key.
   const approver=actor.source==='session'?webAuth.authenticate(req):null;
   if(approver?.source!=='session'||approver.kind!=='human'||approver.role!=='admin'||!webAuth.scope(approver,'agents:manage')||!webAuth.csrf(approver,req))
    return send(res,403,{error:'Human administrator session required'});
   if(pathname==='/api/access-requests')return send(res,200,accessRequests.resolve('user:'+approver.id,data));
   return send(res,200,adminAPI(req.method,pathname,data,'user:'+approver.id));
  }
  // Legacy non-interactive console jobs are not yet owner-scoped.
  // Until they are, limit their management to administrators.
  if(pathname.startsWith('/api/console/')&&actor.role!=='admin')return send(res,403,{error:'Admin-only console API'});
  if(req.method==='POST'&&pathname.startsWith('/api/console/')&&data.identity_id!==undefined&&!webAuth.canIdentity(actor,data.identity_id))
   return send(res,403,{error:'SSH identity not granted'});
  if(req.method==='GET'&&pathname.startsWith('/api/console/jobs/')&&actor.role!=='admin')
   return send(res,403,{error:'Admin-only console history'});
  if(pathname.startsWith('/api/managed-ssh/')){
   if(req.method!=='POST')return send(res,405,{error:'POST required'});
   return send(res,200,await managed.handle(pathname,data,actor));
  }
  const feature=await webFeatures.handle(req,res,pathname,data,actor,scope);
  if(feature!==false)return send(res,200,feature);
  if(actor.role!=='admin'){
   if(pathname!=='/api/state')return send(res,403,{error:'Admin-only management API'});
   const state=adminAPI(req.method,pathname,data);
   const identities=state.identities.filter(i=>webAuth.canIdentity(actor,i.id));
   state.identities=identities;
   state.hosts=state.hosts.filter(h=>identities.some(i=>i.host_id===h.id));
   state.agents=[];state.grants=[];state.leases=[];state.jobs=[];state.audit=[];state.managed_ssh=[];
   return send(res,200,state);
  }
  const result=adminAPI(req.method,pathname,data);
  if(req.method==='GET'&&pathname==='/api/state'&&actor.kind==='human'&&actor.source==='session'&&webAuth.scope(actor,'agents:manage')&&webAuth.stillActive(actor))
   result.access_requests=accessRequests.list();
  if(req.method==='POST'&&pathname==='/api/toggle'&&data.enabled===false){
   if(data.type==='identity')webFeatures.revokeSessions(data.id);
   if(data.type==='host')for(const item of many('SELECT id FROM identities WHERE host_id=?',data.id))webFeatures.revokeSessions(item.id);
  }
  return send(res,200,result);
 }catch(e){
  if(!res.headersSent)send(res,e.status||500,{error:e.status?e.message:'Internal server error'});
  if(!e.status)console.error('request failed:',e);
 }
});
webFeatures=require('./web-features').installWebFeatures(server,{db,DIR,one,many,exec,audit,webAuth});
server.webFeatures=webFeatures;
server.auth=webAuth;
const discord=discordApproval.install({db,dir:DIR,transaction,audit,
 adminId:name=>one("SELECT id FROM web_users WHERE username=? AND kind='human' AND role='admin' AND enabled=1 AND must_change=0",name)?.id,
 inspect:id=>{const j=one('SELECT * FROM jobs WHERE id=?',id);if(!j)return null;const t=allowed(j.agent_id,j.identity_id),principal=activeAgent('id',j.agent_id);return {...j,binding:validJob(j,t,false)&&!hardDenied(j.agent_id,j.identity_id,j.command)?reviewBinding(j,t):null,owner_id:principal?.user_id,target:t?t.username+'@'+t.address+':'+t.port:'Unavailable',requester:principal?.name,reason:one('SELECT reason FROM command_reviews WHERE job_id=?',id)?.reason};},
 decide:({job_id,binding,user_id,approve,discord_id,channel_id,revision})=>{
  const j=one("SELECT * FROM jobs WHERE id=? AND status='pending'",job_id),t=j&&allowed(j.agent_id,j.identity_id);
  if(!j||j.expires<=Date.now()||!standingReviewer(j.agent_id,user_id)||!validJob(j,t,false)||hardDenied(j.agent_id,j.identity_id,j.command)||reviewBinding(j,t)!==binding)err('Request unavailable',403);
  const source={discord_id,channel_id,revision,user_id,binding};
  if(!discord.authorizedDecision(source))err('Discord authorization changed',403);
  return adminAPI('POST','/api/approvals',{job_id,approve},'user:'+user_id,source);
 }});
// Explicit shutdown is required before closing SQLite (in tests and service
// lifecycle), because unref'd maintenance timers still fire while sockets live.
server.shutdown=async()=>{
 clearInterval(leaseMonitor);
 clearInterval(queueMonitor);
 await discord.shutdown();
 await webFeatures.shutdown();
 if(mcpServer.listening)await new Promise(resolve=>mcpServer.close(resolve));
};
if(require.main===module){
 const validPort=p=>Number.isInteger(p)&&p>=1&&p<=65535;
 if(!validPort(PORT)||!validPort(MCP_PORT)||PORT===MCP_PORT)throw Error('PORT and MCP_PORT must be distinct valid TCP ports');
 const fail=(name,error)=>{console.error(name+' listener failed: '+error.message);process.exit(1);};
 server.on('error',e=>fail('Web',e));mcpServer.on('error',e=>fail('MCP',e));
 server.listen(PORT,BIND,()=>console.log('Web UI listening on '+BIND+':'+PORT));
 mcpServer.listen(MCP_PORT,MCP_BIND,()=>console.log('MCP listening on '+MCP_BIND+':'+MCP_PORT));
}
module.exports={server,mcpServer,db,classify,aiCandidate,adminAPI,tool,request,allowed,leased,hash};
