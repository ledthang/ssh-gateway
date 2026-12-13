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

export function createFileRequests({api,capture,isCurrent,onChange}){
 const pending=new Map();
 function pendingFor(session){return pending.get(session);}
 async function run(action,extra={}){
  const context=capture();
  if(!context)throw Error('Connect to a host and open Files first');
  if(!Object.hasOwn(labels,action))throw Error('Unsupported file operation');
  if(pending.has(context.session))throw Error('File operation already running');
  const operation={
   label:labels[action],
   done:Promise.resolve().then(()=>{
    if(!isCurrent(context))throw Error('File context changed before dispatch');
    // Caller parameters cannot replace the bound session or SSH identity.
    return api('/api/sftp/'+action,{
     ...extra,
     path:extra.path??context.dir,
     identity_id:context.identity,
     session_id:context.session
    });
   })
  };
  pending.set(context.session,operation);
  onChange();
  try{return await operation.done;}
  finally{pending.delete(context.session);onChange();}
 }
 return {run,pendingFor};
}
