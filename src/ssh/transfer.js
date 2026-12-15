'use strict';
const {err}=require('../core/validation');
const GiB=2**30;
function transferLimit(gib=10){
 if(!Number.isInteger(gib)||gib<1||gib>1024)err('Transfer limit must be 1–1024 GiB');
 return gib*GiB;
}
function checkSize(size,limit){
 if(!Number.isSafeInteger(size)||size<0)err('Invalid transfer size');
 if(size>Math.min(limit,1024*GiB))err('File size limit exceeded',413);
}

// Pull the next block only after the sink has acknowledged the previous one.
async function downloadFile({sftp,remotePath,call,guard,limit,write,meter}){
 const attrs=await call(sftp,'stat',remotePath);
 if(attrs.size!=null)checkSize(attrs.size,limit);
 const handle=await call(sftp,'open',remotePath,'r');
 let size=0;
 try{
  meter.start();
  for(;;){
   const length=Math.min(65536,limit+1-size),buffer=Buffer.alloc(length);
   let result;
   try{result=await call(sftp,'read',handle,buffer,0,length,size);}
   catch(e){guard();if(e.code===1)break;throw e;}
   const count=Array.isArray(result)?result[0]:result;
   if(!Number.isInteger(count)||count<0||count>length)err('Invalid SFTP read response',502);
   if(count===0)break;
   size+=count;
   checkSize(size,limit);
   await write(buffer.subarray(0,count));
   guard();
   meter.bytes(count);
  }
 }finally{await call(sftp,'close',handle);}
 return size;
}
// JSON downloads retain one fixed-size accumulator, never a list of read buffers.
async function downloadBufferedFile({signal,...options}){
 signal.throwIfAborted();
 let buffer=Buffer.alloc(options.limit),offset=0;
 const release=()=>{buffer=null;};
 signal.addEventListener('abort',release,{once:true});
 try{
  const bytes=await downloadFile({...options,write:chunk=>{
   signal.throwIfAborted();
   chunk.copy(buffer,offset);offset+=chunk.length;
  }});
  signal.throwIfAborted();
  return {data:buffer.toString('base64',0,bytes),bytes};
 }finally{release();signal.removeEventListener('abort',release);}
}
module.exports={transferLimit,checkSize,downloadFile,downloadBufferedFile};
