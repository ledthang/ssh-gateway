'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const root=path.resolve(__dirname,'..');
const {publicAssets}=require('../src/http/assets');
test('HTML has no inline JavaScript and every module entry is explicitly served',()=>{
 for(const name of ['app.html','ui.html','login.html']){
  const html=fs.readFileSync(path.join(root,name),'utf8');
  assert.doesNotMatch(html,/<script(?:\s[^>]*)?>\s*[^<\s]/i);
  const match=html.match(/<script type="module" src="([^"]+)"/);
  assert.ok(match,name);assert.ok(fs.existsSync(publicAssets[match[1]]),name);
  assert.doesNotMatch(html,/Admin token \(memory only\)/);
 }
});
test('browser module imports and stylesheet imports resolve within the explicit asset manifest',()=>{
 for(const [url,file] of Object.entries(publicAssets)){
  assert.ok(fs.existsSync(file),url);
  if(!url.startsWith('/assets/'))continue;
  const source=fs.readFileSync(file,'utf8');
  const matches=url.endsWith('.mjs')?[...source.matchAll(/(?:from\s+|import\s+)['"]([^'"]+)['"]/g)]:[...source.matchAll(/@import url\(['"]([^'"]+)['"]\)/g)];
  for(const match of matches){const target=new URL(match[1],'https://example.com'+url).pathname;assert.ok(publicAssets[target],url+' -> '+target);}
 }
});

test('license metadata and shipped notice paths are present',()=>{
 const pkg=require('../package.json'),lock=require('../package-lock.json');
 assert.equal(pkg.license,'MIT');assert.equal(lock.packages[''].license,pkg.license);
 for(const url of ['/licenses/project.txt','/licenses/xterm.txt','/licenses/addon-fit.txt']){
  assert.match(fs.readFileSync(publicAssets[url],'utf8'),/Permission is hereby granted/i,url);
 }
 assert.ok(fs.existsSync(path.join(root,'THIRD_PARTY_NOTICES.md')));
});
