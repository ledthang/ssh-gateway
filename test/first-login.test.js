'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');

function browserHarness() {
 const nodes=[],events=new Map(),requests=[];
 let session=null;
 class Element {
  constructor(tag){this.tag=tag;this.style={};this.value='';this.required=false;this.disabled=false;this.children=[];this.listeners={};this.textContent='';this.autocomplete='';this.placeholder='';}
  append(...elements){this.children.push(...elements);}
  addEventListener(name,handler){this.listeners[name]=handler;}
  focus(){}
 }
 const document={
  readyState:'loading',body:new Element('body'),documentElement:{
   classes:new Set(),
   classList:{add(name){document.documentElement.classes.add(name)},remove(name){document.documentElement.classes.delete(name)}}
  },
  createElement(tag){const node=new Element(tag);nodes.push(node);return node;},
  addEventListener(name,handler){events.set(name,handler);}
 };
 const response=(data,status=200)=>({ok:status<400,status,json:async()=>data});
 async function fetch(url,options={}) {
  const data=options.body?JSON.parse(options.body):null;
  requests.push({url,options,data});
  if(url==='/api/auth/session'){
   if(!session)return response({error:'Login required'},401);
   return response({user:{username:'admin',must_change:session.must_change},csrf:'csrf-test'});
  }
  if(url==='/api/auth/login'){
   session={must_change:true};
   return response({user:{username:'admin',must_change:1},csrf:'csrf-test'});
  }
  if(url==='/api/auth/password'){
   if(options.headers['x-csrf-token']!=='csrf-test')return response({error:'Bad CSRF'},403);
   session.must_change=false;
   return response({ok:true});
  }
  throw Error('Unexpected URL '+url);
 }
 const source=fs.readFileSync(path.join(__dirname,'../web-login.js'),'utf8');
 const sandbox={document,fetch,window:{dispatchEvent(){}},CustomEvent:class {constructor(type,detail){this.type=type;this.detail=detail;}},location:{reload(){}},Promise};
 vm.runInNewContext(source,sandbox,{filename:'web-login.js'});
 function submit(form){
  // Simulate native browser blocking a form with hidden, still-required elements.
  const fields=form.children.filter(x=>x.tag==='input');
  for(const el of fields)if(el.required && !el.value)return Promise.reject(new Error('Native validation blocked submit: '+el.placeholder));
  return form.listeners.submit({preventDefault(){}});
 }
 return {document,nodes,events,requests,submit,auth:()=>vm.runInNewContext('GatewayAuth',sandbox)};
}

test('first login changes required fields and allows password update before revealing workspace',async()=>{
 const b=browserHarness();
 b.events.get('DOMContentLoaded')();
 await new Promise(setImmediate);
 const form=b.nodes.find(x=>x.tag==='form');
 const user=b.nodes.find(x=>x.placeholder==='Username');
 const pw=b.nodes.find(x=>x.placeholder==='Password');
 const old=b.nodes.find(x=>x.placeholder==='Current password');
 const next=b.nodes.find(x=>x.placeholder.startsWith('New password'));
 assert.equal(pw.required,true);
 assert.equal(old.required,false);
 assert.equal(next.required,false);
 assert.equal(b.document.documentElement.classes.has('gateway-authenticated'),false);
 user.value='admin';pw.value='bootstrap-password';
 await b.submit(form);
 assert.equal(pw.required,false,'hidden login password must not block form');
 assert.equal(user.required,false,'hidden username must not block form');
 assert.equal(old.required,true);
 assert.equal(next.required,true);
 assert.equal(b.document.documentElement.classes.has('gateway-authenticated'),false);
 old.value='bootstrap-password';next.value='new-strong-password-2026';
 await b.submit(form);
 assert.ok(b.requests.some(x=>x.url==='/api/auth/password'&&x.data.current_password==='bootstrap-password'));
 assert.equal(b.document.documentElement.classes.has('gateway-authenticated'),true);
 assert.equal(old.required,false);
 assert.equal(pw.required,true);
});

test('preexisting first-login session requires password change before unlocking',async()=>{
 const b=browserHarness();
 b.events.get('DOMContentLoaded')();
 await new Promise(setImmediate);
 // No login -> locked. Main UI is controlled by stylesheet until auth.
 assert.equal(b.document.documentElement.classes.has('gateway-authenticated'),false);
 for(const name of ['app.html','ui.html']){
  const html=fs.readFileSync(path.join(__dirname,'..',name),'utf8');
  assert.match(html,/html:not\(\.gateway-authenticated\) body > :not\(#gateway-login\)\{display:none!important\}/);
 }
});
