'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const prompt=fs.readFileSync(path.join(__dirname,'../../COMMAND_APPROVAL.md'),'utf8');
const version='v1',revision=version+'-'+crypto.createHash('sha256').update(prompt).digest('hex').slice(0,12);
const MAX_AUTO_RISK=20;
function candidateShape(command,user){
 if(user==='root'||typeof command!=='string')return null;
 // No arbitrary identifiers or raw command text are sent to the provider.
 const unit='[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}';
 if(new RegExp('^systemctl is-enabled '+unit+'$').test(command)&&!/[\r\n]/.test(command))return 'systemctl is-enabled UNIT';
 if(new RegExp('^systemctl show '+unit+' --property=ActiveState,SubState --no-pager$').test(command)&&!/[\r\n]/.test(command))return 'systemctl show UNIT --property=ActiveState,SubState --no-pager';
 return null;
}
function autoAllow(verdict){
 return verdict?.classification==='safe'&&verdict.reason==='read_only'&&Number.isInteger(verdict.risk_score)&&verdict.risk_score>=0&&verdict.risk_score<=MAX_AUTO_RISK;
}
module.exports={prompt,version,revision,MAX_AUTO_RISK,candidateShape,autoAllow};
