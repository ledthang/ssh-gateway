'use strict';
const {createCipheriv,createDecipheriv,randomBytes}=require('node:crypto');
const {readReviewDecision}=require('./ai-review-response');

const MAX_TIMEOUT_MS=4000, MAX_CONCURRENT=2;
const endpointOf=value=>{
 if(typeof value!=='string'||value.length>1024||/[\u0000-\u0020\u007f]/.test(value))return null;
 try{
  const u=new URL(value);
  if(!['https:','http:'].includes(u.protocol)||u.username||u.password||value.includes('?')||value.includes('#'))return null;
  return u.href;
 }catch{return null;}
};
const modelOf=value=>typeof value==='string'&&/^[A-Za-z0-9_.:/@-]{1,128}$/.test(value)?value:null;
const isSecret=value=>typeof value==='string'&&/^[\x21-\x7e]{1,2048}$/.test(value);
function bad(message,status=400){throw Object.assign(new Error(message),{status});}
function getKey(value){
 if(typeof value!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(value))return null;
 const k=Buffer.from(value,'base64');
 return k.length===32&&k.toString('base64')===value?k:null;
}
const aad=endpoint=>Buffer.from('ssh-gateway/reviewer/v1:'+endpoint);
function seal(value,endpoint,key){
 const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv);
 cipher.setAAD(aad(endpoint));
 const encrypted=Buffer.concat([cipher.update(value,'utf8'),cipher.final()]);
 return Buffer.concat([iv,cipher.getAuthTag(),encrypted]).toString('base64');
}
function unseal(value,endpoint,key){
 if(!key)return null;
 try{
  const b=Buffer.from(value,'base64');
  if(b.length<29||b.length>2076)return null;
  const cipher=createDecipheriv('aes-256-gcm',key,b.subarray(0,12));
  cipher.setAAD(aad(endpoint));cipher.setAuthTag(b.subarray(12,28));
  const secret=Buffer.concat([cipher.update(b.subarray(28)),cipher.final()]).toString('utf8');
  return isSecret(secret)?secret:null;
 }catch{return null;}
}
function install(db,env=process.env,fetcher=globalThis.fetch){
 db.exec("CREATE TABLE IF NOT EXISTS ai_review_settings(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL,mode TEXT NOT NULL,endpoint TEXT,model TEXT,timeout_ms INTEGER,secret_box TEXT)");
 const row=db.prepare('SELECT * FROM ai_review_settings WHERE id=1');
 const write=db.prepare(`INSERT INTO ai_review_settings(id,revision,mode,endpoint,model,timeout_ms,secret_box)
 VALUES(1,1,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET revision=revision+1,mode=excluded.mode,
 endpoint=excluded.endpoint,model=excluded.model,timeout_ms=excluded.timeout_ms,secret_box=excluded.secret_box`);
 const allowed=()=>[...new Set([env.AI_REVIEW_URL,...String(env.AI_REVIEW_ALLOWED_URLS||'').split(',').slice(0,8)].map(v=>endpointOf(v?.trim())).filter(Boolean))];
 const key=()=>getKey(env.AI_REVIEW_SETTINGS_KEY);
 const settings=()=>{
  const saved=row.get();
  if(!saved||saved.mode==='environment'){
   const endpoint=endpointOf(env.AI_REVIEW_URL),model=modelOf(env.AI_REVIEW_MODEL),secret=env.AI_REVIEW_KEY||'';
   return {revision:saved?.revision??0,mode:'environment',endpoint,model,secret,
    timeout_ms:MAX_TIMEOUT_MS,enabled:!!(endpoint&&model&&(!secret||isSecret(secret))),has_secret:!!secret};
  }
  if(saved.mode!=='custom')return {revision:saved.revision,mode:'disabled',enabled:false,timeout_ms:MAX_TIMEOUT_MS,has_secret:false};
  const approved=allowed().includes(saved.endpoint);
  const secret=saved.secret_box?unseal(saved.secret_box,saved.endpoint,key()):'';
  return {revision:saved.revision,mode:'custom',endpoint:approved?saved.endpoint:null,model:saved.model,
   timeout_ms:saved.timeout_ms,secret,enabled:approved&&secret!==null,has_secret:!!saved.secret_box};
 };
 function summary(){
  const {secret,...state}=settings();
  return {...state,allowed_endpoints:allowed(),can_store_secret:!!key()};
 }
 function save(data){
  if(!data||typeof data!=='object'||Array.isArray(data))bad('Invalid reviewer settings');
  if(!['disabled','environment','custom'].includes(data.mode))bad('Invalid reviewer mode');
  if(data.mode!=='custom'){
   write.run(data.mode,null,null,null,null);
   return summary();
  }
  const endpoint=endpointOf(data.endpoint),model=modelOf(data.model),timeout=data.timeout_ms;
  if(!endpoint||!allowed().includes(endpoint))bad('Endpoint is not on the deployment allowlist');
  if(!model)bad('Invalid model identifier');
  if(!Number.isInteger(timeout)||timeout<500||timeout>MAX_TIMEOUT_MS)bad('Timeout must be 500–4000 ms');
  let box=null;
  if(Object.hasOwn(data,'secret')){
   if(data.secret!==null){
    if(!isSecret(data.secret))bad('Invalid API key');
    if(!endpoint.startsWith('https:'))bad('A saved key requires HTTPS');
    const k=key();if(!k)bad('Set a reviewer settings encryption key before saving an API key');
    box=seal(data.secret,endpoint,k);
   }
  }else{
   const previous=row.get();
   if(previous?.mode==='custom'&&previous.secret_box){
    if(previous.endpoint!==endpoint)bad('Remove or replace the saved key before changing endpoint');
    box=previous.secret_box;
   }
  }
  write.run('custom',endpoint,model,timeout,box);
  return summary();
 }
 let inFlight=0;
 async function query(config,messages){
  if(!config.enabled||inFlight>=MAX_CONCURRENT)return null;
  inFlight++;
  try{
   const response=await fetcher(config.endpoint,{method:'POST',redirect:'error',signal:AbortSignal.timeout(config.timeout_ms),
    headers:{'Content-Type':'application/json',...(config.secret?{'Authorization':'Bearer '+config.secret}:{})},
    body:JSON.stringify({model:config.model,messages,temperature:0,max_tokens:50})});
   return await readReviewDecision(response);
  }catch{return null;}finally{inFlight--;}
 }
 async function test(){
  const config=settings();
  if(!config.enabled)return {ok:false,error:'Reviewer is not ready. Check the saved configuration.'};
  const decision=await query(config,[{role:'user',content:'Connection test. Return exactly {"decision":"review"}.'}]);
  return decision==='review'?{ok:true}:{ok:false,error:'Provider did not return the expected bounded test response.'};
 }
 function unchanged(config){
  const current=settings();
  return current.enabled&&current.revision===config.revision&&current.endpoint===config.endpoint&&
   current.model===config.model&&current.secret===config.secret&&current.timeout_ms===config.timeout_ms;
 }
 return {settings,summary,save,query,test,unchanged};
}
module.exports={install};
