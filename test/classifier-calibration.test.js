'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {DatabaseSync}=require('node:sqlite');
const {install}=require('../src/approval/provider');
const {evaluate}=require('../src/approval/calibration');
const policy=require('../src/approval/policy');
test('calibration measures exact production shapes, valid verdicts, coverage and latency without executing commands',async()=>{
 const db=new DatabaseSync(':memory:'),requests=[];
 try{
  const responses=[
   '{"classification":"safe","risk_score":0,"reason":"read_only"}',
   '{"classification":"unknown","risk_score":100,"reason":"uncertain"}',
   '{"classification":"safe","risk_score":20,"reason":"read_only"}',
   'invalid'
  ];
  const reviewer=install(db,{},async(_url,options)=>{
   requests.push(JSON.parse(options.body));
   return new Response(JSON.stringify({choices:[{finish_reason:'stop',message:{role:'assistant',content:responses.shift()}}]}),{headers:{'content-type':'application/json'}});
  });
  reviewer.save({revision:0,mode:'custom',endpoint:'https://example.com/chat/completions',model:'fixture-model',timeout_ms:4000});
  let tick=0;const report=await evaluate(reviewer,{samples:2,clock:()=>tick+=10});
  assert.equal(report.policy_revision,policy.revision);assert.equal(report.samples,4);
  assert.equal(report.safe_coverage,.5);assert.equal(report.valid_verdict_rate,.75);
  assert.equal(report.unexpected_eligible,0);assert.equal(report.deterministic_exclusions,9);
  assert.equal(report.results[0].escalated,1);assert.equal(report.results[1].unavailable_or_invalid,1);
  assert.equal(report.results[0].p95_ms,10);
  assert.equal(requests.length,4);
  for(const body of requests){
   assert.equal(body.messages[0].content,policy.prompt);
   assert.ok(['systemctl is-enabled UNIT','systemctl show UNIT --property=ActiveState,SubState --no-pager'].includes(JSON.parse(body.messages[1].content).operation));
   assert.equal(body.temperature,0);assert.equal(body.max_tokens,96);
   assert.ok(!JSON.stringify(body).includes('fixture.service'));
  }
 }finally{db.close();}
});
test('calibration rejects disabled or changed settings and unbounded sample counts',async()=>{
 await assert.rejects(evaluate({},{samples:101}),/Samples/);
 await assert.rejects(evaluate({settings:()=>({enabled:false})}),/not ready/);
 let calls=0;
 const reviewer={settings:()=>({enabled:true}),unchanged:()=>calls===0,query:async()=>{calls++;return null;}};
 await assert.rejects(evaluate(reviewer,{samples:2}),/changed/);
 assert.equal(calls,1);
});
