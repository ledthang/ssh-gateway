'use strict';
const path=require('node:path');
const {spawn}=require('node:child_process');
const {prepareCommand}=require('../ssh/connection');
function createConsole({one,exec,audit,err,DIR}){
const consoleRunning=new Map(),tasks=new Set();
let stopping=false;
function consoleTarget(identityId){
 return one('SELECT i.id,i.username,i.key_path,h.address,h.port FROM identities i JOIN hosts h ON h.id=i.host_id WHERE i.id=? AND i.enabled=1 AND h.enabled=1',identityId);
}
function runConsoleCommand(id){
 if(stopping){exec("UPDATE console_jobs SET status='interrupted',completed=? WHERE id=? AND status='queued'",Date.now(),id);return Promise.resolve();}
 const task=executeConsole(id);tasks.add(task);task.then(()=>tasks.delete(task),()=>tasks.delete(task));return task;
}
async function executeConsole(id){
 const j=one('SELECT * FROM console_jobs WHERE id=?',id);
 if(!j || j.status!=='queued')return;
 const t=consoleTarget(j.identity_id);
 if(!t){exec("UPDATE console_jobs SET status='denied',completed=? WHERE id=?",Date.now(),id);return;}
 let prepared;try{prepared=prepareCommand(DIR,t,j.command);}catch{/* Missing or invalid credentials fail closed. */}
 if(!prepared){
  exec("UPDATE console_jobs SET status='failed',stderr=?,completed=? WHERE id=?",'Invalid SSH credentials or host key configuration',Date.now(),id);return;
 }
 let child;try{child=spawn('/usr/bin/ssh',prepared.args,{env:{PATH:'/usr/bin:/bin',HOME:path.resolve(DIR)},stdio:['ignore','pipe','pipe'],detached:true});}catch{prepared.cleanup();exec("UPDATE console_jobs SET status='failed',stderr='SSH process could not start',completed=? WHERE id=?",Date.now(),id);return;}
 child.once('close',prepared.cleanup);child.once('error',prepared.cleanup);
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
 const status=stopping?'interrupted':previous==='cancelling'?'cancelled':reason==='timed_out'?'timed_out':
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

 async function shutdownConsole(){
  stopping=true;
  for(const child of consoleRunning.values())try{process.kill(-child.pid,'SIGKILL');}catch{}
  await Promise.allSettled([...tasks]);
  exec("UPDATE console_jobs SET status='interrupted',completed=? WHERE status IN ('queued','running','cancelling')",Date.now());
 }
 return {consoleTarget,runConsoleCommand,cancelConsole,revokeConsole,shutdownConsole};
}
module.exports={createConsole};
