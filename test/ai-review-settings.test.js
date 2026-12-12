'use strict';
const assert=require('node:assert/strict'),test=require('node:test');
const {DatabaseSync}=require('node:sqlite');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {install,ipKind,destination,resolveDestination}=require('../ai-review-settings');
const provider='https://review.example.com/v1/chat/completions';
const other='https://review-alt.example.com/v1/chat/completions';
const exampleKey='synthetic-provider-fixture-only';
const config={mode:'custom',endpoint:provider,model:'synthetic-model',timeout_ms:1000};
function fixture(t,env={},fetcher){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'approval-settings-test-'));
 const db=new DatabaseSync(':memory:');t.after(()=>{db.close();fs.rmSync(dir,{recursive:true,force:true});});
 const settings=install(db,env,fetcher,dir);
 return {db,dir,settings,save:data=>settings.save({revision:settings.summary().revision,...data})};
}
function outcome(decision='review'){
 return Response.json({choices:[{finish_reason:'stop',message:{role:'assistant',content:JSON.stringify({decision})}}]});
}
test('fresh settings are disabled; legacy environment never becomes an active provider',t=>{
 const {settings:s,save}=fixture(t,{AI_REVIEW_URL:provider,AI_REVIEW_MODEL:'env-model',AI_REVIEW_KEY:exampleKey});
 assert.equal(s.summary().mode,'disabled');
 assert.equal(s.summary().enabled,false);
 assert.equal(s.summary().migration_pending,true);
 assert.equal(JSON.stringify(s.summary()).includes(exampleKey),false);
 assert.throws(()=>save({mode:'environment'}),/Invalid/);
 assert.equal(save(config).enabled,true);
 assert.equal(s.summary().migration_pending,false);
 assert.throws(()=>s.save({...config,revision:0}),/Settings changed/);
});
test('public and pinned private destination policy rejects special addresses and unsafe URLs',async t=>{
 const {settings:s,save}=fixture(t);
 for(const ip of ['127.0.0.1','169.254.169.254','100.100.100.200','192.0.2.10','::1','0.0.0.0','224.0.0.1'])assert.equal(ipKind(ip),'blocked');
 assert.equal(ipKind([10,0,0,8].join('.')),'private');
 assert.throws(()=>save({...config,endpoint:provider+'?debug=1'}),/URL/);
 assert.throws(()=>save({...config,endpoint:'http://review.example.com/v1/chat/completions'}),/HTTP/);
 assert.throws(()=>save({...config,destination_ip:'127.0.0.1'}),/not permitted/);
 assert.throws(()=>save({...config,endpoint:'https://127.0.0.1/v1/chat/completions'}),/not permitted/);
 assert.throws(()=>save({...config,endpoint:'https://2130706433/v1/chat/completions'}),/not permitted/);
 assert.throws(()=>save({...config,endpoint:'https://review.example.com/other'}),/URL/);
 assert.throws(()=>save({...config,timeout_ms:5000}),/Timeout/);
 const pin=[10,0,0,8].join('.');
 assert.equal(destination('http://review.example.com/v1/chat/completions',pin),pin);
 assert.throws(()=>destination('https://'+pin+'/v1/chat/completions',null),/explicit/);
 assert.throws(()=>save({...config,endpoint:'http://review.example.com/v1/chat/completions',destination_ip:pin,secret:exampleKey}),/HTTPS/);
 const url=new URL(provider),signal=AbortSignal.timeout(1000);
 await assert.rejects(resolveDestination(url,null,signal,async()=>[pin]),/not public/);
 await assert.rejects(resolveDestination(url,null,signal,async()=>['8.8.8.8',pin]),/not public/);
 assert.equal(await resolveDestination(url,pin,signal,async()=>{throw Error('unexpected DNS');}),pin);
 assert.equal(save(config).enabled,true);
 const pending=s.settings();save({mode:'disabled'});assert.equal(s.unchanged(pending),false);
});
test('generated key persists, credentials are encrypted, redacted and bound to destination',t=>{
 const {db,dir,settings:s,save}=fixture(t);
 assert.equal(s.summary().can_store_secret,true);
 const result=save({...config,secret:exampleKey});
 assert.equal(result.has_secret,true);assert.equal(Object.hasOwn(result,'secret'),false);
 assert.equal(JSON.stringify(db.prepare('SELECT * FROM ai_review_settings').get()).includes(exampleKey),false);
 assert.equal(fs.statSync(path.join(dir,'approval-settings.key')).mode&0o777,0o600);
 assert.equal(install(db,{},undefined,dir).settings().secret,exampleKey);
 assert.throws(()=>save({...config,endpoint:other}),/Remove or replace/);
 assert.throws(()=>save({...config,destination_ip:[10,0,0,8].join('.')}),/Remove or replace/);
 save({mode:'disabled'});assert.equal(s.summary().has_secret,true);assert.equal(s.summary().enabled,false);
 assert.equal(save(config).enabled,true);
 fs.unlinkSync(path.join(dir,'approval-settings.key'));
 assert.equal(s.summary().enabled,false);assert.equal(s.summary().secret_unavailable,true);
 assert.equal(save({...config,secret:null}).has_secret,false);
});
test('old saved configuration is disabled on migration and requires explicit review',t=>{
 const db=new DatabaseSync(':memory:');t.after(()=>db.close());
 db.exec("CREATE TABLE ai_review_settings(id INTEGER PRIMARY KEY,revision INTEGER NOT NULL,mode TEXT NOT NULL,endpoint TEXT,model TEXT,timeout_ms INTEGER,secret_box TEXT)");
 db.prepare('INSERT INTO ai_review_settings VALUES(1,4,?,?,?,?,NULL)').run('custom',provider,'old-model',1000);
 const s=install(db,{});assert.equal(s.summary().mode,'disabled');assert.equal(s.summary().revision,5);
 assert.equal(s.summary().endpoint,provider);assert.equal(s.summary().migration_pending,true);
 assert.equal(s.save({...config,revision:5}).enabled,true);
});
test('test connection sends only a fixed synthetic input and fails closed',async t=>{
 const requests=[];
 const {settings:s,save}=fixture(t,{},async(url,options)=>{requests.push({url,options});return outcome(requests.length===1?'review':'allow');});
 save(config);assert.deepEqual(await s.test(),{ok:true});
 assert.equal(requests[0].url,provider);assert.equal(requests[0].options.redirect,'error');
 assert.equal(Object.hasOwn(requests[0].options.headers,'Authorization'),false);
 const body=JSON.parse(requests[0].options.body);assert.equal(body.model,config.model);
 assert.match(body.messages[0].content,/Connection test/);assert.equal((await s.test()).ok,false);
});
test('provider requests are globally bounded and transport failures leave review pending',async t=>{
 const unblock=[];
 const {settings:s,save}=fixture(t,{},()=>new Promise(resolve=>unblock.push(resolve)));
 save(config);const a=s.query(s.settings(),[]),b=s.query(s.settings(),[]);
 assert.equal(await s.query(s.settings(),[]),null);assert.equal(unblock.length,2);
 for(const release of unblock)release(new Response(null,{status:503}));
 assert.deepEqual(await Promise.all([a,b]),[null,null]);
});
