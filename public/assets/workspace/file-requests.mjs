// Owns in-flight operations only. The controller owns the active pane context.
const labels=Object.freeze({
 list:'Loading directory…',
 download:'Downloading…',
 preview:'Reading preview…',
 upload:'Uploading…',
 rename:'Renaming…',
 remove:'Deleting…',
 mkdir:'Creating folder…'
});

const transferId=()=>Array.from(globalThis.crypto.getRandomValues(new Uint8Array(16)),byte=>byte.toString(16).padStart(2,'0')).join('');

export function createFileRequests({api,capture,isCurrent,onChange}){
 const pending=new Map();
 function pendingFor(session){return pending.get(session);}
 async function run(action,extra={}){
  const context=capture();
  if(!context)throw Error('Connect to a host and open Files first');
  if(!Object.hasOwn(labels,action))throw Error('Unsupported file operation');
  if(pending.has(context.session))throw Error('File operation already running');
  const id=action==='upload'||action==='download'?transferId():null;
  const operation={
   label:labels[action],transferId:id,cancelling:false,context,
   done:Promise.resolve().then(()=>{
    if(!isCurrent(context))throw Error('File context changed before dispatch');
    // Caller parameters cannot replace the bound session or SSH identity.
    return api('/api/sftp/'+action,{
     ...extra,
     path:extra.path??context.dir,
     identity_id:context.identity,
     session_id:context.session,
     ...(id?{transfer_id:id}:{})
    });
   })
  };
  pending.set(context.session,operation);
  onChange();
  try{return await operation.done;}
  finally{pending.delete(context.session);onChange();}
 }
 async function cancel(){
  const context=capture();
  const operation=context&&pending.get(context.session);
  if(!operation?.transferId||operation.cancelling||!isCurrent(operation.context))return;
  operation.cancelling=true;onChange();
  try{
   await api('/api/sftp/cancel',{identity_id:context.identity,session_id:context.session,transfer_id:operation.transferId});
  }catch(error){
   operation.cancelling=false;onChange();
   if(pending.get(context.session)===operation&&isCurrent(operation.context))throw error;
  }
 }
 return {run,pendingFor,cancel};
}
