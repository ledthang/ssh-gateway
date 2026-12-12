'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {execFileSync}=require('node:child_process');
const MAGIC=Buffer.from('SGKEY1\0'),TMP='/dev/shm';
const ID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const root=dir=>path.resolve(dir,'keys');
function managedId(dir,file){
 const relative=path.relative(root(dir),path.resolve(file));
 if(relative==='..'||relative.startsWith('..'+path.sep)||path.isAbsolute(relative))return null;
 const [id,name,...rest]=relative.split(path.sep);
 if(!ID.test(id)||name!=='id_ed25519'||rest.length)throw Error('Invalid managed key location');
 return id;
}
function read(file){
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{const s=fs.fstatSync(fd);if(!s.isFile()||(s.mode&0o077)||s.size>65536)throw Error('Invalid private key file permissions or size');return fs.readFileSync(fd);}finally{fs.closeSync(fd);}
}
function master(dir){
 const local=path.join(dir,'ssh-storage.key'),external=process.env.SSH_STORAGE_KEY_FILE;
 const key=read(external||local);
 if(key.length!==32){key.fill(0);throw Error('SSH storage key must be exactly 32 binary bytes');}
 const marker=path.join(dir,'ssh-storage-key.id');
 if(fs.existsSync(marker)&&read(marker).toString('ascii')!==crypto.createHash('sha256').update(key).digest('hex')){key.fill(0);throw Error('SSH storage key does not match this volume');}
 return key;
}
function seal(key,id,plain){
 const iv=crypto.randomBytes(12),cipher=crypto.createCipheriv('aes-256-gcm',key,iv);
 cipher.setAAD(Buffer.from('ssh-gateway/managed-key/v1:'+id));
 const body=Buffer.concat([cipher.update(plain),cipher.final()]);
 return Buffer.concat([MAGIC,iv,cipher.getAuthTag(),body]);
}
function encrypted(data){return data.subarray(0,MAGIC.length).equals(MAGIC);}
function unseal(key,id,data){
 if(!encrypted(data)||data.length<=MAGIC.length+28)throw Error('Invalid encrypted managed key');
 const i=MAGIC.length,decipher=crypto.createDecipheriv('aes-256-gcm',key,data.subarray(i,i+12));
 decipher.setAAD(Buffer.from('ssh-gateway/managed-key/v1:'+id));decipher.setAuthTag(data.subarray(i+12,i+28));
 return Buffer.concat([decipher.update(data.subarray(i+28)),decipher.final()]);
}
function assertDirectory(dir){const s=fs.lstatSync(dir);if(!s.isDirectory()||s.isSymbolicLink()||(s.mode&0o077))throw Error('Unsafe managed key directory');}
function atomic(file,bytes){
 const tmp=file+'.sealed-'+crypto.randomUUID();
 try{
  const fd=fs.openSync(tmp,'wx',0o600);
  try{fs.writeFileSync(fd,bytes);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  fs.renameSync(tmp,file);
  const parent=fs.openSync(path.dirname(file),'r');try{fs.fsyncSync(parent);}finally{fs.closeSync(parent);}
 }finally{fs.rmSync(tmp,{force:true});}
}
function initialize(dir){
 const local=path.join(dir,'ssh-storage.key'),external=process.env.SSH_STORAGE_KEY_FILE;
 assertDirectory(root(dir));
 const files=[];
 for(const entry of fs.readdirSync(root(dir),{withFileTypes:true})){
  if(!ID.test(entry.name)||!entry.isDirectory())throw Error('Unexpected managed key directory entry');
  const folder=path.join(root(dir),entry.name);assertDirectory(folder);
  const file=path.join(folder,'id_ed25519');
  if(fs.existsSync(file))files.push([entry.name,file]);
 }
 if(!external&&!fs.existsSync(local)){
  if(fs.existsSync(path.join(dir,'ssh-storage-key.id')))throw Error('Missing SSH storage key; restore it before startup');
  for(const [,file] of files){const data=read(file);try{if(encrypted(data))throw Error('Missing SSH storage key; restore it before startup');}finally{data.fill(0);}}
  const key=crypto.randomBytes(32);try{atomic(local,key);}finally{key.fill(0);}
 }
 const key=master(dir);
 try{
  const marker=path.join(dir,'ssh-storage-key.id');
  // Validate all ciphertext before modifying any legacy files.
  for(const [id,file] of files){const data=read(file);try{if(encrypted(data)){const p=unseal(key,id,data);p.fill(0);}}finally{data.fill(0);}}
  if(!fs.existsSync(marker))atomic(marker,Buffer.from(crypto.createHash('sha256').update(key).digest('hex')));
  for(const [id,file] of files){const data=read(file);try{if(!encrypted(data)){if(!data.toString('ascii',0,40).startsWith('-----BEGIN OPENSSH PRIVATE KEY-----'))throw Error('Unexpected legacy managed key format');atomic(file,seal(key,id,data));}}finally{data.fill(0);}}
 }finally{key.fill(0);}
 if(fs.existsSync(TMP)&&fs.statfsSync(TMP).type===0x01021994){const stale=runtimeRoot(dir);if(fs.existsSync(stale)){assertDirectory(stale);fs.rmSync(stale,{recursive:true,force:true});}}
}
function load(dir,file){
 const id=managedId(dir,file);if(!id)return fs.readFileSync(file);
 assertDirectory(path.dirname(file));const key=master(dir);
 try{return unseal(key,id,read(file));}finally{key.fill(0);}
}
function runtimeRoot(dir){return path.join(TMP,'ssh-gateway-'+process.getuid()+'-'+crypto.createHash('sha256').update(path.resolve(dir)).digest('hex').slice(0,24));}
function temporary(dataDir){
 if(fs.statfsSync(TMP).type!==0x01021994)throw Error('Managed SSH requires a Linux tmpfs at /dev/shm');
 const parent=runtimeRoot(dataDir);fs.mkdirSync(parent,{recursive:true,mode:0o700});assertDirectory(parent);
 const dir=fs.mkdtempSync(path.join(parent,'key-'));fs.chmodSync(dir,0o700);
 return {dir,cleanup:()=>fs.rmSync(dir,{recursive:true,force:true})};
}
function materialize(dir,file){
 if(!managedId(dir,file))return {file,cleanup:()=>{}};
 const temp=temporary(dir);let plain;
 try{plain=load(dir,file);const output=path.join(temp.dir,'identity');fs.writeFileSync(output,plain,{flag:'wx',mode:0o600});return {file:output,cleanup:temp.cleanup};}
 catch(e){temp.cleanup();throw e;}finally{plain?.fill(0);}
}
function generate(dir,id,file){
 const temp=temporary(dir);let key,plain;
 try{
  key=master(dir);
  const output=path.join(temp.dir,'identity');
  execFileSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','ssh-gateway-'+id,'-f',output],{timeout:5000,stdio:'ignore'});
  plain=read(output);atomic(file,seal(key,id,plain));
  fs.copyFileSync(output+'.pub',file+'.pub',fs.constants.COPYFILE_EXCL);fs.chmodSync(file+'.pub',0o600);
 }finally{plain?.fill(0);key?.fill(0);temp.cleanup();}
}
function protect(dir,id,plain){const key=master(dir);try{return seal(key,id,plain);}finally{key.fill(0);}}
function reveal(dir,id,data){const key=master(dir);try{return unseal(key,id,data);}finally{key.fill(0);}}
module.exports={initialize,load,materialize,generate,managedId,protect,reveal};
