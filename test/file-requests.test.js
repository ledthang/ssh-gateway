'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
test('file requests bind session and identity, serialize per session and release on failure',async()=>{
 const {createFileRequests}=await import('../public/assets/workspace/file-requests.mjs');
 let context={session:'fixture-a',identity:7,dir:'/tmp',generation:1},release,calls=0,updates=0;
 const requests=createFileRequests({
  capture:()=>context&&({...context}),
  isCurrent:captured=>!!context&&Object.keys(captured).every(key=>captured[key]===context[key]),
  onChange:()=>updates++,
  api:async(route,data)=>{
   calls++;assert.equal(route,'/api/sftp/list');assert.equal(data.identity_id,7);assert.equal(data.session_id,'fixture-a');assert.equal(data.path,'/tmp');
   return new Promise(resolve=>{release=resolve;});
  }
 });
 const first=requests.run('list',{identity_id:99,session_id:'foreign'});
 assert.equal(requests.pendingFor('fixture-a').label,'Loading directory…');
 await assert.rejects(requests.run('list'),/already running/);
 await Promise.resolve();assert.equal(calls,1);
 release({entries:[]});assert.deepEqual(await first,{entries:[]});
 assert.equal(requests.pendingFor('fixture-a'),undefined);assert.equal(updates,2);
 const stale=requests.run('list');context={...context,generation:2};
 await assert.rejects(stale,/context changed/);assert.equal(calls,1);
 assert.equal(requests.pendingFor('fixture-a'),undefined);assert.equal(updates,4);
 context=null;await assert.rejects(requests.run('list'),/Connect to a host/);
});
