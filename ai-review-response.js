'use strict';

const MAX_REVIEW_BODY_BYTES = 16 * 1024;
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);

// Accept only the complete structured verdict requested in the prompt. Matching
// the JSON grammar here also rejects duplicate keys without last-key-wins parsing.
const allowVerdict = /^[ \t\r\n]*\{[ \t\r\n]*"decision"[ \t\r\n]*:[ \t\r\n]*"allow"[ \t\r\n]*\}[ \t\r\n]*$/;
function isAllowPayload(payload) {
 if(!isObject(payload)||!Array.isArray(payload.choices)||payload.choices.length!==1)return false;
 const choice=payload.choices[0],message=choice?.message;
 return isObject(choice)&&choice.finish_reason==='stop'&&isObject(message)&&message.role==='assistant'&&
  message.refusal==null&&message.tool_calls==null&&message.function_call==null&&
  typeof message.content==='string'&&message.content.length<=256&&allowVerdict.test(message.content);
}

async function readReviewAllow(response) {
 if(!response.ok||!response.body||!/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type')||'')){
  if(response.body)await response.body.cancel().catch(()=>{});
  return false;
 }
 const reader=response.body.getReader();
 const decoder=new TextDecoder('utf-8',{fatal:true});
 let bytes=0,raw='';
 try {
  while(true){
   const {value,done}=await reader.read();
   if(done)break;
   bytes+=value.byteLength;
   if(bytes>MAX_REVIEW_BODY_BYTES)return false;
   raw+=decoder.decode(value,{stream:true});
  }
  raw+=decoder.decode();
  return isAllowPayload(JSON.parse(raw));
 }catch{
  return false;
 }finally{
  await reader.cancel().catch(()=>{});
  reader.releaseLock();
 }
}
module.exports={readReviewAllow};
