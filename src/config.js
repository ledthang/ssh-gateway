'use strict';
const path=require('node:path');
const {loadRecoveryDestinations}=require('./services/recovery');
const {loadSerialPort}=require('./services/serial-access');
const {version}=require('../package.json');
function loadConfig(env=process.env){
 const port=(name,fallback)=>{const value=Number(env[name]||fallback);if(!Number.isInteger(value)||value<1||value>65535)throw Error(name+' must be a valid TCP port');return value;};
 const webPort=port('PORT',3000),mcpPort=port('MCP_PORT',3001);
 if(webPort===mcpPort)throw Error('PORT and MCP_PORT must be distinct');
 const revision=env.SSH_GATEWAY_BUILD_REVISION||'';
 if(revision&&!/^[a-f0-9]{7,40}$/.test(revision))throw Error('Invalid build revision');
 const buildVersion=revision?version+'+'+revision.slice(0,7):version;
 return Object.freeze({DIR:path.resolve(env.DATA_DIR||'./data'),PORT:webPort,BIND:env.BIND||'127.0.0.1',MCP_PORT:mcpPort,MCP_BIND:env.MCP_BIND||'127.0.0.1',version,revision,buildVersion,recoveryDestinations:loadRecoveryDestinations(env.RECOVERY_CONSOLES_JSON),serialPort:loadSerialPort(env.SERIAL_PORT_JSON)});
}
module.exports={loadConfig};
