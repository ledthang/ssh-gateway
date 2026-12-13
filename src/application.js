'use strict';
const {loadConfig}=require('./config');
const {openStorage,migrateAccountAccess}=require('./core/storage');
const validation=require('./core/validation');
const {createRetention}=require('./core/retention');
const {createAuthorization}=require('./core/authorization');
const {createExecution}=require('./services/execution');
const {createConsole}=require('./services/console');
const {createAdminAPI}=require('./http/admin');
const {createMcp}=require('./http/mcp');
const {createSerialAccess}=require('./services/serial-access');
const {createRecovery}=require('./services/recovery');
const {createWeb}=require('./http/web');
const {createSettingsHandler}=require('./http/settings');
const {createDiscordBridge}=require('./services/discord-bridge');
const managedSSH=require('./ssh/managed');
function createApplication(config=loadConfig()){
 const {DIR}=config,storage=openStorage(DIR),{db,one,many,exec,audit,hash}=storage;
 let execution,webFeatures,discord,consoleService;
 const webAuth=require('./auth/identity').install(db,console.log,id=>{execution.clearStanding(id,null);execution.revoke(id,null);},(uid,id,initiator)=>{
  execution.revokeLostAccountAccess(uid,id);
  consoleService.revokeLostConsoleAccess(uid,id,initiator);
  webFeatures.revokeLostAccountAccess(uid,id,initiator);
 },DIR);
 const reviewer=require('./approval/provider').install(db,process.env,undefined,DIR);
 migrateAccountAccess(storage);
 const authorization=createAuthorization({...storage,...validation,webAuth,canConnect:id=>managed.canConnect(id)});
 const retention=createRetention({...config,...storage,...validation});
 const accessRequests=require('./access/requests').install({...storage,webAuth,admit:retention.admitWrite,allowed:(a,i)=>authorization.allowed(a,i)?.mode==='temporary'});
 const managed=managedSSH.install({db,DIR,one,many,exec,audit,webAuth,revokeIdentity:(id,initiator)=>{execution.clearStanding(null,id);execution.revoke(null,id);consoleService.revokeConsole(id,initiator);webFeatures.revokeSessions(id,initiator);}});
 const enrollment=require('./services/enrollment').createEnrollment({...storage,...validation,webAuth,managed});
 const shared={enrollment,retention,...config,...storage,...validation,...authorization,webAuth,reviewer,accessRequests,managed,getDiscord:()=>discord,getWebFeatures:()=>webFeatures};
 execution=createExecution(shared);
 consoleService=createConsole(shared);
 const adminAPI=createAdminAPI({...shared,...execution,...consoleService});
 const {mcpServer,tool}=createMcp({...shared,...execution});
 const handleSettings=createSettingsHandler(shared);
 const recovery=createRecovery(shared);
 const serialAccess=createSerialAccess(shared);
 const server=createWeb({...shared,recovery,adminAPI,handleSettings,describeApproval:execution.describeApproval,approvalReuseOptions:execution.approvalReuseOptions,consoleAPI:consoleService.consoleAPI});
 webFeatures=require('./ssh/workspace').installWebFeatures(server,{managed,db,DIR,one,many,exec,audit,webAuth,retention,transaction:storage.transaction});
 server.webFeatures=webFeatures;server.auth=webAuth;
 discord=createDiscordBridge({...shared,...execution,adminAPI});
 retention.start();execution.start();
 let shutdownPromise,closePromise;
 const closeListener=listener=>listener.listening?new Promise((resolve,reject)=>listener.close(error=>error?reject(error):resolve())):Promise.resolve();
 server.shutdown=()=>shutdownPromise??=(async()=>{
  retention.stop();execution.stop();
  const mcpClosed=closeListener(mcpServer);
  await Promise.all([mcpClosed,discord.shutdown(),webFeatures.shutdown(),execution.shutdown(),consoleService.shutdownConsole()]);
 })();
 const close=()=>closePromise??=(async()=>{
  const webClosed=closeListener(server);
  await Promise.all([webClosed,server.shutdown()]);
  db.close();
 })();
 return {server,mcpServer,db,classify:execution.classify,aiCandidate:execution.aiCandidate,adminAPI,tool,request:execution.request,allowed:authorization.allowed,leased:authorization.leased,serialAccess,hash,config,close};
}
module.exports={createApplication};
