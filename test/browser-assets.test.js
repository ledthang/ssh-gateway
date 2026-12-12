'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const root=path.resolve(__dirname,'..');
for(const name of ['app.html','ui.html']){
 test('browser inline JavaScript parses: '+name,()=>{
  const html=fs.readFileSync(path.join(root,name),'utf8');
  const matches=[...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)];
  const scripts=matches.map(m=>m[1]).filter(Boolean);
  assert.ok(scripts.length,'expected browser script');
  for(const source of scripts)assert.doesNotThrow(()=>new vm.Script(source,{filename:name}));
  assert.match(html,/\/web-login\.js/);
  assert.doesNotMatch(html,/Admin token \(memory only\)/);
 });
}
