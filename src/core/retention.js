'use strict';
const fs=require('node:fs');
const DAY=86400000;
const LIMITS=Object.freeze({payloadDays:7,tombstoneDays:30,payloadRows:1000,tombstones:20000,payloadBytes:64*1024*1024,auditRows:250000,reserveBytes:256*1024*1024});
const terminal="status NOT IN ('pending','queued','running','cancelling')";
const present="(command IS NOT NULL OR stdout IS NOT NULL OR stderr IS NOT NULL)";
const bytes="(COALESCE(length(CAST(command AS BLOB)),0)+COALESCE(length(CAST(stdout AS BLOB)),0)+COALESCE(length(CAST(stderr AS BLOB)),0))";
function createRetention({DIR,one,many,exec,transaction,audit,err,limits=LIMITS,clock=Date.now,space=()=>{const s=fs.statfsSync(DIR);return s.bavail*s.bsize;}}){
 let timer;
 function measure(){
  const result={};
  for(const table of ['jobs','console_jobs']){
   const row=one('SELECT COUNT(*) n,COALESCE(SUM('+bytes+'),0) bytes FROM '+table+' WHERE '+terminal+' AND '+present);
   result[table]={payload_rows:row.n,payload_bytes:row.bytes,terminal_rows:one('SELECT COUNT(*) n FROM '+table+' WHERE '+terminal).n};
  }
  let free=null;try{free=space();if(!Number.isFinite(free)||free<0)free=null;}catch{}
  const auditRows=one('SELECT COUNT(*) n FROM audit').n,payloadBytes=result.jobs.payload_bytes+result.console_jobs.payload_bytes,payloadRows=result.jobs.payload_rows+result.console_jobs.payload_rows,tombstones=result.jobs.terminal_rows+result.console_jobs.terminal_rows;
  const reasons=[];
  if(free===null||free<limits.reserveBytes)reasons.push('disk_reserve');
  if(payloadBytes>=limits.payloadBytes||payloadRows>=limits.payloadRows)reasons.push('history_payload');
  if(tombstones>=limits.tombstones)reasons.push('history_metadata');
  if(auditRows>=limits.auditRows)reasons.push('audit_capacity');
  return {...result,payload_bytes:payloadBytes,payload_rows:payloadRows,terminal_rows:tombstones,audit_rows:auditRows,free_bytes:free,admission_blocked:!!reasons.length,reasons,limits};
 }
 function sweep(){
  const now=clock(),payloadCut=now-limits.payloadDays*DAY,tombCut=now-limits.tombstoneDays*DAY;
  let redacted=0,deleted=0;
  transaction(()=>{
   for(const table of ['jobs','console_jobs'])redacted+=exec('UPDATE '+table+' SET command=NULL,stdout=NULL,stderr=NULL,result_revoked=1 WHERE '+terminal+' AND created<? AND '+present,payloadCut).changes;
   let m=measure(),count=m.payload_rows,size=m.payload_bytes;
   const rows=many("SELECT 'jobs' kind,id,created,"+bytes+" bytes FROM jobs WHERE "+terminal+" AND "+present+" UNION ALL SELECT 'console_jobs',id,created,"+bytes+" FROM console_jobs WHERE "+terminal+" AND "+present+" ORDER BY created,id LIMIT 2000");
   for(const row of rows){
    if(count<limits.payloadRows&&size<limits.payloadBytes)break;
    redacted+=exec('UPDATE '+row.kind+' SET command=NULL,stdout=NULL,stderr=NULL,result_revoked=1 WHERE id=?',row.id).changes;count--;size-=row.bytes;
   }
   m=measure();let total=m.terminal_rows;
   const old=many("SELECT 'jobs' kind,id,created FROM jobs WHERE "+terminal+" UNION ALL SELECT 'console_jobs',id,created FROM console_jobs WHERE "+terminal+" ORDER BY created,id LIMIT 2000");
   for(const row of old){
    if(row.created>=tombCut&&total<limits.tombstones)break;
    if(row.kind==='jobs'){
     exec('DELETE FROM command_reviews WHERE job_id=?',row.id);exec('DELETE FROM discord_decisions WHERE job_id=?',row.id);
     exec('DELETE FROM discord_deliveries WHERE job_id=? AND finished=1',row.id);
    }
    deleted+=exec('DELETE FROM '+row.kind+' WHERE id=?',row.id).changes;total--;
   }
   exec('DELETE FROM discord_deliveries WHERE finished=1 AND job_id NOT IN (SELECT id FROM jobs)');
   if(redacted||deleted)audit('system','history.retention',JSON.stringify({redacted,deleted}));
  });
  return measure();
 }
 function status(){try{return measure();}catch{return {admission_blocked:true,reasons:['storage_unavailable'],free_bytes:null,limits};}}
 function admit(){
  let current=status();
  if(current.reasons.some(r=>r==='history_payload'||r==='history_metadata')&&!current.reasons.includes('disk_reserve')){
   try{current=sweep();}catch{err('Storage maintenance unavailable',503);}
  }
  if(current.admission_blocked)err('Command admission paused: storage pressure',503);
 }
 function maintain(){try{if(!status().reasons.includes('disk_reserve'))sweep();}catch{/* Admission remains fail closed. */}}
 function start(){if(timer)return;maintain();timer=setInterval(maintain,60000);timer.unref();}
 function stop(){if(timer)clearInterval(timer);timer=null;}
 return {status,admit,sweep,start,stop};
}
module.exports={createRetention,LIMITS};
