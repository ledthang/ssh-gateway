'use strict';
const {loadConfig}=require('./config');
const {openStorage,migrateAccountAccess}=require('./core/storage');
const validation=require('./core/validation');
const {createAuthorization}=require('./core/authorization');
const {createExecution}=require('./services/execution');
const {createConsole}=require('./services/console');
const {createAdminAPI}=require('./http/admin');
const {createMcp}=require('./http/mcp');
const {createWeb}=require('./http/web');
const {createSettingsHandler}=require('./http/settings');
const {createDiscordBridge}=require('./services/discord-bridge');
const managedSSH=require('./ssh/managed');
function createApplication(config=loadConfig()){
 const {DIR}=config,storage=openStorage(DIR),{db,one,many,exec,audit,hash}=storage;
 let execution,webFeatures,discord,consoleService;
 const webAuth=require('./auth/identity').install(db,console.log,id=>{execution.clearStanding(id,null);execution.revoke(id,null);},(uid,id)=>execution.revokeLostAccountAccess(uid,id),DIR);
 const reviewer=require('./approval/provider').install(db,process.env,undefined,DIR);
 migrateAccountAccess(storage);
 const authorization=createAuthorization({...storage,...validation,webAuth});
 const accessRequests=require('./access/requests').install({...storage,allowed:(a,i)=>authorization.allowed(a,i)?.mode==='temporary'});
 const managed=managedSSH.install({db,DIR,one,many,exec,audit,webAuth,revokeIdentity:id=>{execution.clearStanding(null,id);execution.revoke(null,id);consoleService.revokeConsole(id);webFeatures.revokeSessions(id);}});
 const shared={...config,...storage,...validation,...authorization,webAuth,reviewer,accessRequests,managed,getDiscord:()=>discord,getWebFeatures:()=>webFeatures};
 execution=createExecution(shared);
 consoleService=createConsole(shared);
 const adminAPI=createAdminAPI({...shared,...execution,...consoleService});
 const {mcpServer,tool}=createMcp({...shared,...execution});
 const handleSettings=createSettingsHandler(shared);
 const server=createWeb({...shared,adminAPI,handleSettings,consoleAPI:consoleService.consoleAPI});
 webFeatures=require('./ssh/workspace').installWebFeatures(server,{db,DIR,one,many,exec,audit,webAuth});
 server.webFeatures=webFeatures;server.auth=webAuth;
 discord=createDiscordBridge({...shared,...execution,adminAPI});
 execution.start();
 let shutdownPromise,closePromise;
 const closeListener=listener=>listener.listening?new Promise((resolve,reject)=>listener.close(error=>error?reject(error):resolve())):Promise.resolve();
 server.shutdown=()=>shutdownPromise??=(async()=>{
  execution.stop();
  const mcpClosed=closeListener(mcpServer);
  await Promise.all([mcpClosed,discord.shutdown(),webFeatures.shutdown(),execution.shutdown(),consoleService.shutdownConsole()]);
 })();
 const close=()=>closePromise??=(async()=>{
  const webClosed=closeListener(server);
  await Promise.all([webClosed,server.shutdown()]);
  db.close();
 })();
 return {server,mcpServer,db,classify:execution.classify,aiCandidate:execution.aiCandidate,adminAPI,tool,request:execution.request,allowed:authorization.allowed,leased:authorization.leased,hash,config,close};
}
module.exports={createApplication};
