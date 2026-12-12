'use strict';
const assert=require('node:assert/strict');
const test=require('node:test');
const {readReviewAllow}=require('../ai-review-response');

const answer=(content='{"decision":"allow"}',message={},choice={})=>({
 choices:[{finish_reason:'stop',message:{role:'assistant',content,...message},...choice}]
});
const response=(body,options={})=>new Response(JSON.stringify(body),{
 headers:{'Content-Type':'application/json; charset=utf-8'},...options
});

test('accepts a complete assistant allow verdict with JSON whitespace',async()=>{
 assert.equal(await readReviewAllow(response(answer(' { "decision": "allow" }\n'))),true);
});

test('leaves deferred, incomplete, and ambiguous verdicts for human review',async()=>{
 const invalid=[
  answer('{"decision":"review"}'),
  answer('{"decision":"allow","note":"example"}'),
  answer('{"decision":"allow","decision":"allow"}'),
  answer('{"decision":"allow"} trailing text'),
  answer('{"decision":"allow"}',{role:'user'}),
  answer('{"decision":"allow"}',{refusal:'unavailable'}),
  answer('{"decision":"allow"}',{tool_calls:[]}),
  answer('{"decision":"allow"}',{}, {finish_reason:'length'}),
  {choices:[...answer().choices,...answer().choices]},
  {choices:[]},null
 ];
 for(const body of invalid)assert.equal(await readReviewAllow(response(body)),false);
});

test('requires successful JSON and bounds a streamed provider response',async()=>{
 assert.equal(await readReviewAllow(response(answer(),{status:503})),false);
 assert.equal(await readReviewAllow(response(answer(),{headers:{'Content-Type':'text/plain'}})),false);
 const broken=new Response(Uint8Array.of(0xff),{headers:{'Content-Type':'application/json'}});
 assert.equal(await readReviewAllow(broken),false);
 let cancelled=false;
 const body=new ReadableStream({
  pull(controller){controller.enqueue(new Uint8Array(8192).fill(32));},
  cancel(){cancelled=true;}
 });
 const oversized=new Response(body,{headers:{'Content-Type':'application/json'}});
 assert.equal(await readReviewAllow(oversized),false);
 assert.equal(cancelled,true);
});
