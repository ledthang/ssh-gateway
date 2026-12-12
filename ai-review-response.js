'use strict';

const MAX_REVIEW_BODY_BYTES = 16 * 1024;
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);

// Accept only the complete structured verdict requested in the prompt. Matching
// the JSON grammar here also rejects duplicate keys without last-key-wins parsing.
const verdict = /^[ \t\r\n]*\{[ \t\r\n]*"decision"[ \t\r\n]*:[ \t\r\n]*"(allow|review)"[ \t\r\n]*\}[ \t\r\n]*$/;
function decisionFromPayload(payload) {
 if(!isObject(payload)||!Array.isArray(payload.choices)||payload.choices.length!==1)return null;
 const choice=payload.choices[0],message=choice?.message;
 return isObject(choice)&&choice.finish_reason==='stop'&&isObject(message)&&message.role==='assistant'&&
  message.refusal==null&&message.tool_calls==null&&message.function_call==null&&
  typeof message.content==='string'&&message.content.length<=256
  ?verdict.exec(message.content)?.[1]??null:null;
}

async function readReviewDecision(response) {
 if(!response.ok||!response.body||!/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type')||'')){
  if(response.body)await response.body.cancel().catch(()=>{});
  return null;
 }
 const reader=response.body.getReader();
 const decoder=new TextDecoder('utf-8',{fatal:true});
 let bytes=0,raw='';
 try {
  while(true){
   const {value,done}=await reader.read();
   if(done)break;
   bytes+=value.byteLength;
   if(bytes>MAX_REVIEW_BODY_BYTES)return null;
   raw+=decoder.decode(value,{stream:true});
  }
  raw+=decoder.decode();
  return decisionFromPayload(JSON.parse(raw));
 }catch{
  return null;
 }finally{
  await reader.cancel().catch(()=>{});
  reader.releaseLock();
 }
}
const readReviewAllow=async response=>await readReviewDecision(response)==='allow';
module.exports={readReviewAllow,readReviewDecision};
