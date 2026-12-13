'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {reservedControl,isGrowth}=require('../src/http/control');
test('reserved capacity requires authenticated scoped administrator and CSRF',()=>{
 let actor=null,scope=true,csrf=true;
 const auth={authenticate:(_req,touch)=>{assert.equal(touch,false);return actor;},stillActive:()=>true,scope:()=>scope,csrf:()=>csrf};
 const req={method:'POST'};
 assert.equal(reservedControl('/api/auth/login',req,auth),false);
 assert.equal(reservedControl('/api/toggle',req,auth),false);
 actor={role:'operator'};assert.equal(reservedControl('/api/toggle',req,auth),false);
 actor={role:'admin'};assert.equal(reservedControl('/api/toggle',req,auth),true);
 scope=false;assert.equal(reservedControl('/api/toggle',req,auth),false);scope=true;csrf=false;assert.equal(reservedControl('/api/toggle',req,auth),false);
 assert.equal(isGrowth('/api/toggle',{enabled:false}),false);assert.equal(isGrowth('/api/toggle',{enabled:true}),true);
 assert.equal(isGrowth('/api/sftp/upload',{}),true);assert.equal(isGrowth('/api/keys/revoke',{}),false);
});
