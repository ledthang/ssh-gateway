'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
test('file model keeps context, path validation and sorting independent of DOM',async()=>{
 const {remoteJoin,sameContext,validName,visibleEntries,MAX_SELECTION,MAX_TRANSFER_BYTES}=await import('../public/assets/workspace/file-model.mjs');
 assert.equal(remoteJoin('/','..'),'/');
 assert.equal(remoteJoin('.','..'),'..');
 assert.equal(remoteJoin('..','..'),'../..');
 assert.equal(remoteJoin('/srv/data','..'),'/srv');
 assert.equal(remoteJoin('/srv','file.txt'),'/srv/file.txt');
 for(const invalid of ['', '.', '..', 'a/b', 'a\n', 'a\r','a\0'])assert.equal(validName(invalid),false);
 assert.equal(validName('a b.txt'),true);
 const context={session:'fixture',dir:'.',generation:1};
 assert.equal(sameContext(context,{...context}),true);
 for(const changed of [{generation:2},{dir:'/tmp'},{session:'other'}])assert.equal(sameContext(context,{...context,...changed}),false);
 assert.equal(sameContext(null,context),false);
 const entries=[{name:'b.txt',is_dir:false,size:2,mtime:4},{name:'a.txt',is_dir:false,size:9,mtime:1},{name:'z',is_dir:true,size:0,mtime:0}];
 const names=(filter,sort)=>visibleEntries(entries,filter,sort).map(e=>e.name);
 assert.deepEqual(names('','name'),['z','a.txt','b.txt']);
 assert.deepEqual(names('','name-desc'),['z','b.txt','a.txt']);
 assert.deepEqual(names('','size'),['z','a.txt','b.txt']);
 assert.deepEqual(names('','modified'),['z','b.txt','a.txt']);
 assert.deepEqual(names('A.TXT','name'),['a.txt']);
 assert.deepEqual(entries.map(e=>e.name),['b.txt','a.txt','z']);
 assert.equal(MAX_SELECTION,20);assert.equal(MAX_TRANSFER_BYTES,8388608);
});

test('dot entries are hidden before filtering and sorting unless explicitly shown',async()=>{
 const {visibleEntries}=await import('../public/assets/workspace/file-model.mjs');
 const entries=[{name:'.private.txt',is_dir:false},{name:'notes.txt',is_dir:false},{name:'.config',is_dir:true}];
 assert.deepEqual(visibleEntries(entries,'','name').map(e=>e.name),['notes.txt']);
 assert.deepEqual(visibleEntries(entries,'private','name'),[]);
 assert.deepEqual(visibleEntries(entries,'private','name',true).map(e=>e.name),['.private.txt']);
 assert.deepEqual(visibleEntries(entries,'','name',true).map(e=>e.name),['.config','.private.txt','notes.txt']);
});
