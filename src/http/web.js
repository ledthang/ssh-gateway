'use strict';
const http=require('node:http'),fs=require('node:fs');
const {readWithLimit,send,listenerOptions,gate,configureListener}=require('./response');
const {LOGIN_UI,ADMIN_UI,APP_UI,publicAssets}=require('./assets');
function createWeb({one,many,webAuth,audit,managed,accessRequests,adminAPI,getWebFeatures,handleSettings,buildVersion}){
const admit=gate();
const server=configureListener(http.createServer(listenerOptions,async(req,res)=>{
 try {
  const url=new URL(req.url,'http://localhost'),pathname=url.pathname;
  if(pathname==='/healthz')return send(res,200,{ok:true});
  if(!admit(req,res,req.method==='POST'&&pathname==='/api/sftp/upload'))return;
  if(req.method==='GET'&&Object.hasOwn(publicAssets,pathname)){
   res.writeHead(200,{'content-type':pathname.endsWith('.svg')?'image/svg+xml':pathname.endsWith('.css')?'text/css':pathname.endsWith('.txt')?'text/plain; charset=utf-8':'application/javascript',
    'x-content-type-options':'nosniff','cache-control':pathname.startsWith('/assets/')?'no-store':'public,max-age=3600'});
   return fs.createReadStream(publicAssets[pathname]).pipe(res);
  }
  if(req.method==='GET'&&['/','/admin','/login'].includes(pathname)){
   const browser=webAuth.authenticate(req),signedIn=browser?.source==='session'&&!browser.must_change&&!webAuth.mfaRequired(browser.id);
   const next=url.searchParams.get('next')==='/admin'?'/admin':'/';
   if(pathname!=='/login'&&!signedIn){
    res.writeHead(303,{location:'/login?next='+encodeURIComponent(pathname),'cache-control':'no-store'});return res.end();
   }
   if(pathname==='/login'&&signedIn&&url.searchParams.get('mfa')!=='setup'){
    res.writeHead(303,{location:next,'cache-control':'no-store'});return res.end();
   }
   if(pathname==='/admin'&&browser.role!=='admin'){
    res.writeHead(303,{location:'/','cache-control':'no-store'});return res.end();
   }
   res.writeHead(200,{'content-type':'text/html; charset=utf-8','cache-control':'no-store','x-frame-options':'DENY',
    'content-security-policy':"default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"});
   return res.end((pathname==='/login'?LOGIN_UI:pathname==='/'?APP_UI:ADMIN_UI).replaceAll('__APP_VERSION__',buildVersion));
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
  if(pathname==='/api/auth/logout'){if(req.method!=='POST')return send(res,405,{error:'POST required'});getWebFeatures().revokeUserSessions(actor.id);audit('user:'+actor.id,'web.logout',actor.id);return send(res,200,webAuth.logout(res,actor));}
  if(pathname==='/api/auth/me')return send(res,200,webAuth.read(actor,pathname));
  if(pathname==='/api/auth/session'&&req.method==='GET')return send(res,200,webAuth.rotateCsrf(actor));
  if(pathname==='/api/auth/password'){if(req.method!=='POST')return send(res,405,{error:'POST required'});const result=webAuth.api(actor,pathname,data);audit('user:'+actor.id,'web.password.change',actor.id);return send(res,200,result);}
  if(pathname==='/api/auth/mfa/start'||pathname==='/api/auth/mfa/confirm'){
   if(req.method!=='POST')return send(res,405,{error:'POST required'});
   const result=webAuth.api(actor,pathname,data);
   if(pathname.endsWith('/confirm')){getWebFeatures().revokeUserSessions(actor.id);audit('user:'+actor.id,'web.mfa.enrolled',actor.id);}
   return send(res,200,result);
  }
  if(webAuth.mfaRequired(actor.id))return send(res,403,{error:'Administrator authenticator enrollment required'});
  if(pathname.startsWith('/api/settings/'))return await handleSettings(req,res,pathname,data,actor);
  if(pathname.startsWith('/api/users')||pathname.startsWith('/api/groups')||pathname.startsWith('/api/keys')){
   const result=req.method==='GET'?webAuth.read(actor,pathname+url.search):webAuth.api(actor,pathname,data);
   if(req.method==='POST')audit('user:'+actor.id,'web.identity.'+pathname.slice(5),data.id??data.user_id??data.username??'');
   // Disabling an account or changing its privileges disconnects live SSH sessions.
   if(req.method==='POST'&&['/api/users/update','/api/users/reset'].includes(pathname))getWebFeatures().revokeUserSessions(data.id);
   if(req.method==='POST'&&['/api/users/grant','/api/groups/member'].includes(pathname))getWebFeatures().revokeUserSessions(null);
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
   if(pathname==='/api/approvals'&&data.approve===true){
    const owner=one('SELECT k.user_id FROM jobs j JOIN web_keys k ON k.agent_id=j.agent_id WHERE j.id=?',data.job_id);
    if(owner?.user_id===approver.id)return send(res,403,{error:'A distinct human administrator must approve the command'});
   }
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
  if(req.method==='POST'&&['/api/hosts/update','/api/hosts/archive','/api/hosts/group-rename','/api/identities/update','/api/identities/archive'].includes(pathname)){
   if(actor.source!=='session'||actor.kind!=='human'||actor.role!=='admin')return send(res,403,{error:'Human administrator session required'});
   return send(res,200,adminAPI(req.method,pathname,data,'user:'+actor.id));
  }
  const feature=await getWebFeatures().handle(req,res,pathname,data,actor,scope);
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
  if(req.method==='GET'&&pathname==='/api/state'&&actor.source==='key'){
   // A read-only administrative key must not inherit unrelated command/audit data.
   if(!webAuth.scope(actor,'agents:manage')){result.agents=[];result.grants=[];result.leases=[];result.jobs=[];result.audit=[];}
   if(!webAuth.scope(actor,'hosts:manage'))result.managed_ssh=[];
  }
  if(req.method==='GET'&&pathname==='/api/state'&&actor.kind==='human'&&actor.source==='session'&&webAuth.scope(actor,'agents:manage')&&webAuth.stillActive(actor))
   result.access_requests=accessRequests.list();
  if(req.method==='POST'&&pathname==='/api/toggle'&&data.enabled===false){
   if(data.type==='identity')getWebFeatures().revokeSessions(data.id);
   if(data.type==='host')for(const item of many('SELECT id FROM identities WHERE host_id=?',data.id))getWebFeatures().revokeSessions(item.id);
  }
  return send(res,200,result);
 }catch(e){
  if(!res.headersSent)send(res,e.status||500,{error:e.status?e.message:'Internal server error'});
  if(!e.status)console.error('Web request failed:',e.code||e.name||'Error');
 }
}));

 return server;
}
module.exports={createWeb};
