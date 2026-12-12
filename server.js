'use strict';
const {createApplication}=require('./src/application');
const application=createApplication();
const {server,mcpServer,config}=application;
if(require.main===module){
 const fail=(name,error)=>{console.error(name+' listener failed: '+error.message);process.exit(1);};
 server.on('error',e=>fail('Web',e));mcpServer.on('error',e=>fail('MCP',e));
 server.listen(config.PORT,config.BIND,()=>console.log('Web UI listening on '+config.BIND+':'+config.PORT));
 mcpServer.listen(config.MCP_PORT,config.MCP_BIND,()=>console.log('MCP listening on '+config.MCP_BIND+':'+config.MCP_PORT));
}
module.exports=application;
