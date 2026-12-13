'use strict';
const statusRoutes=new Map([
 ['/api/state','web:read'],['/api/workspace/state','web:read'],['/api/auth/logout',null],['/api/auth/me',null],['/api/auth/session',null],
 ['/api/console/cancel','ssh:connect'],['/api/jobs/cancel','agents:manage'],['/api/keys/revoke','users:manage'],['/api/leases/revoke','agents:manage'],['/api/toggle','hosts:manage'],['/api/users/update','users:manage'],['/api/users/reset','users:manage'],['/api/users/grant','users:manage'],['/api/hosts/share','web:read'],['/api/groups/member','users:manage'],['/api/managed-ssh/revoke','hosts:manage']
]);
function reservedControl(pathname,req,auth){
 const scope=pathname.startsWith('/api/console/jobs/')?'ssh:connect':statusRoutes.get(pathname);
 if(scope===undefined)return false;
 const actor=auth.authenticate(req,false);
 return !!(actor&&actor.role==='admin'&&auth.stillActive(actor)&&(!scope||auth.scope(actor,scope))&&(req.method!=='POST'||auth.csrf(actor,req)));
}
function isGrowth(path,data){
 if(['/api/auth/logout','/api/auth/password','/api/auth/mfa/start','/api/auth/mfa/confirm','/api/keys/revoke','/api/leases/revoke','/api/jobs/cancel','/api/console/cancel','/api/managed-ssh/revoke','/api/managed-ssh/cancel-rotation','/api/hosts/archive','/api/identities/archive'].includes(path))return false;
 if(['/api/toggle','/api/users/update','/api/users/grant','/api/hosts/share','/api/groups/member'].includes(path)&&data.enabled===false)return false;
 if(path==='/api/grants'&&(data.mode==='denied'||data.enabled===false))return false;
 if(path==='/api/approvals'&&data.approve!==true)return false;
 if(path==='/api/settings/discord'&&data.enabled===false||path==='/api/settings/reviewer'&&data.mode==='disabled')return false;
 if(path==='/api/command-policy/deny'&&data.enabled===true)return false;
 return true;
}
function storageError(error){return Number.isInteger(error?.errcode)&&[8,10,11,13,14,26].includes(error.errcode&255);}
module.exports={reservedControl,isGrowth,storageError};
