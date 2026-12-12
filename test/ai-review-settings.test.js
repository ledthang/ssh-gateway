'use strict';
const assert=require('node:assert/strict'),test=require('node:test');
const {DatabaseSync}=require('node:sqlite');
const {install}=require('../ai-review-settings');
const provider='https://review.example.com/v1/chat/completions';
const other='https://review-alt.example.com/v1/chat/completions';
const exampleKey='synthetic-provider-fixture-only';
const config={mode:'custom',endpoint:provider,model:'synthetic-model',timeout_ms:1000};
function fixture(t,env,fetcher){
 const db=new DatabaseSync(':memory:');t.after(()=>db.close());
 return {db,settings:install(db,env,fetcher)};
}
function outcome(decision='review'){
 return Response.json({choices:[{finish_reason:'stop',message:{role:'assistant',content:JSON.stringify({decision})}}]});
}
test('deployment fallback is overridden by disabled or saved settings',t=>{
 const env={AI_REVIEW_URL:provider,AI_REVIEW_MODEL:'env-model'};
 const {settings:s}=fixture(t,env);
 assert.equal(s.summary().mode,'environment');
 assert.equal(s.summary().enabled,true);
 assert.equal(s.save({mode:'disabled'}).enabled,false);
 assert.equal(s.save(config).model,config.model);
 assert.equal(s.save({mode:'environment'}).model,'env-model');
});
test('settings enforce deployment-pinned destinations and bounded timeouts',t=>{
 const env={AI_REVIEW_ALLOWED_URLS:provider};
 const {settings:s}=fixture(t,env);
 assert.throws(()=>s.save({...config,endpoint:other}),/allowlist/);
 assert.throws(()=>s.save({...config,endpoint:provider+'?debug=1'}),/allowlist/);
 assert.throws(()=>s.save({...config,timeout_ms:5000}),/Timeout/);
 assert.throws(()=>s.save({...config,secret:exampleKey}),/encryption key/);
 assert.equal(s.save(config).enabled,true);
 const pending=s.settings();
 s.save({mode:'disabled'});
 assert.equal(s.unchanged(pending),false);
 s.save(config);
 delete env.AI_REVIEW_ALLOWED_URLS;
 assert.equal(s.summary().enabled,false);
});
test('saved API keys are encrypted, redacted, and bound to their endpoint',t=>{
 const env={AI_REVIEW_ALLOWED_URLS:provider+','+other,AI_REVIEW_SETTINGS_KEY:Buffer.alloc(32,7).toString('base64')};
 const {db,settings:s}=fixture(t,env);
 const result=s.save({...config,secret:exampleKey});
 assert.equal(result.has_secret,true);
 assert.equal(Object.hasOwn(result,'secret'),false);
 assert.equal(JSON.stringify(db.prepare('SELECT * FROM ai_review_settings').get()).includes(exampleKey),false);
 assert.equal(s.settings().secret,exampleKey);
 assert.throws(()=>s.save({...config,endpoint:other}),/Remove or replace/);
 env.AI_REVIEW_SETTINGS_KEY=Buffer.alloc(32,8).toString('base64');
 assert.equal(s.summary().enabled,false);
 assert.equal(s.save({...config,endpoint:other,secret:null}).has_secret,false);
});
test('test connection sends only a fixed synthetic input and fails closed',async t=>{
 const requests=[];
 const {settings:s}=fixture(t,{AI_REVIEW_ALLOWED_URLS:provider},async(url,options)=>{
  requests.push({url,options});return outcome(requests.length===1?'review':'allow');
 });
 s.save(config);
 assert.deepEqual(await s.test(),{ok:true});
 assert.equal(requests[0].url,provider);
 assert.equal(requests[0].options.redirect,'error');
 assert.equal(Object.hasOwn(requests[0].options.headers,'Authorization'),false);
 const body=JSON.parse(requests[0].options.body);
 assert.equal(body.model,config.model);
 assert.match(body.messages[0].content,/Connection test/);
 assert.equal(await s.test().then(v=>v.ok),false);
});
test('provider requests are globally bounded and transport failures leave review pending',async t=>{
 const unblock=[];
 const {settings:s}=fixture(t,{AI_REVIEW_ALLOWED_URLS:provider},()=>new Promise(resolve=>unblock.push(resolve)));
 s.save(config);
 const a=s.query(s.settings(),[]),b=s.query(s.settings(),[]);
 assert.equal(await s.query(s.settings(),[]),null);
 assert.equal(unblock.length,2);
 for(const release of unblock)release(new Response(null,{status:503}));
 assert.deepEqual(await Promise.all([a,b]),[null,null]);
});
