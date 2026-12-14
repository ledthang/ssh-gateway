import {$,node} from '../shared/dom.mjs';
import {UI} from '../shared/dialog.mjs';
import {state,notice,api,hasCapability} from './state.mjs';
import {connectedTab} from './shell.mjs';
import {fileSize,remoteJoin,sameContext,validName,MAX_SELECTION,MAX_TRANSFER_BYTES} from './file-model.mjs';
import {createFileRequests} from './file-requests.mjs';
import {renderFileCrumbs,renderFileTable,renderFileSelection} from './file-view.mjs';
let listing=null,loadedDir='.',sort='name';
const chosen=new Map(),preview=$('textPreview');
const PREVIEW_LIMIT=64*1024;
let previewFile=null;

// A pane generation cannot be revived by reopening the same session.
function captureContext(){
 const tab=connectedTab();
 return tab&&hasCapability(tab.identity,'sftp:read')&&state.view==='terminal'&&state.filesOpen&&state.fileSession===tab.sessionId
  ?{session:tab.sessionId,identity:tab.identity,dir:$('remoteDir').value,generation:state.browseSequence}:null;
}
function currentContext(context){return sameContext(context,captureContext());}
let preparing=null;
function paneBusy(){
 const context=captureContext();
 return context&&(requests.pendingFor(context.session)||(sameContext(context,preparing?.context)?preparing:null));
}
function uploadResult(message='',error=false,warning=false){
 const result=$('uploadResult');
 result.textContent=message;result.classList.toggle('error',error);result.classList.toggle('state-warning',warning);
 result.hidden=!message;
 $('fileFeedback').hidden=!message&&!paneBusy();
}
function updateFileControls(){
 const context=captureContext(),active=!!context,busy=paneBusy(),writable=active&&hasCapability(context.identity,'sftp:write');
 for(const id of ['sftpReload','sftpHome','sftpHidden','sftpParent','fileEditPath','upload','mkdir','uploadFile'])$(id).disabled=!active||!!busy;
 $('sftpSync').disabled=!active||!!busy||chosen.size>0;
 const loaded=!!listing&&currentContext(listing.context);
 for(const id of ['upload','mkdir','uploadFile'])$(id).disabled=!writable||!loaded||!!busy;
 $('upload').title=loaded?'Upload to '+loadedDir:'Upload';
 const progress=busy&&currentContext(busy.context)?busy.progress:null,bar=$('fileProgress');
 $('fileFeedback').hidden=!busy&&!$('uploadResult').textContent;
 $('uploadResult').hidden=!!busy||!$('uploadResult').textContent;
 $('fileActivity').hidden=!busy;
 bar.hidden=!busy;
 if(progress?.total>0){bar.max=progress.total;bar.value=progress.bytes;}
 else{bar.removeAttribute('value');bar.removeAttribute('max');}
 const percent=progress?.total>0?Math.floor(100*progress.bytes/progress.total)+'% · ':'';
 const label=busy?.cancelling?'Cancelling…':progress?.phase==='publishing'?'Publishing file… Cancellation is no longer available.':
  progress?.phase==='writing'?'SFTP written: '+percent+fileSize(progress.bytes)+' / '+fileSize(progress.total):
  progress?.phase==='reading'?'SFTP read: '+fileSize(progress.bytes):busy?.label||'';
 if($('fileActivity').textContent!==label)$('fileActivity').textContent=label;
 const canCancel=!!busy?.transferId&&currentContext(busy.context);
 $('fileCancel').hidden=!canCancel;$('fileCancel').disabled=!canCancel||busy.cancelling||progress?.phase==='publishing';
 const selected=chosen.size===1?[...chosen.values()][0]:null,valid=active&&!busy&&!!selected&&currentContext(selected.context);
 $('fileReadOnly').hidden=!active||writable;
 if(preview.open&&(!currentContext(previewFile?.context)||selected!==previewFile))closePreview();
 $('filePreview').disabled=!valid||selected.is_dir||selected.size>PREVIEW_LIMIT;
 $('filePreview').title=valid&&!selected.is_dir&&selected.size>PREVIEW_LIMIT?'Preview requires a file of at most 64 KiB':'Read-only text preview';
 $('fileOpen').disabled=!valid||selected.is_dir;$('fileRename').disabled=!valid||!writable;$('fileDelete').disabled=!writable||!!busy||!chosen.size||![...chosen.values()].every(f=>currentContext(f.context));
}
const requests=createFileRequests({api,capture:captureContext,isCurrent:currentContext,onChange:updateFileControls,isVisible:()=>!document.hidden});
const sftp=requests.run;
$('fileCancel').onclick=async()=>{
 try{await requests.cancel();}
 catch(error){notice(error.message,true);}
};
function syncSelection(){
 state.fileSelection=chosen.size===1?[...chosen.values()][0]:null;
 renderFileSelection(chosen);
 updateFileControls();
}
function setFileSelection(file){chosen.clear();if(file&&currentContext(file.context))chosen.set(file.name,file);syncSelection();}
function resetFilePane(){preparing=null;uploadResult();closePreview();listing=null;loadedDir='.';chosen.clear();$('sftpHidden').setAttribute('aria-pressed','false');sort='name';$('fileCrumbs').replaceChildren();syncSelection();}
function toggleFile(file,checked){if(!currentContext(file.context))return;if(checked){if(chosen.size>=MAX_SELECTION&&!chosen.has(file.name)){notice('Select at most '+MAX_SELECTION+' entries',true);syncSelection();return;}chosen.set(file.name,file);}else chosen.delete(file.name);syncSelection();}
function selectedFile(){const file=state.fileSelection;return file&&currentContext(file.context)?file:null;}
function openFile(){const file=selectedFile();if(!file||paneBusy())return;if(file.is_dir){$('remoteDir').value=remoteJoin(file.path,file.name);void browse();}else void download(file.name);}
$('fileOpen').onclick=()=>{const file=selectedFile();if(file&&!file.is_dir&&!paneBusy())void download(file.name);};
function clearPreview(){
 previewFile=null;
 $('textPreviewName').textContent='';
 $('textPreviewStatus').textContent='';
 $('textPreviewSource').value='';
 $('textPreviewContent').hidden=true;
}
function closePreview(){
 clearPreview();
 if(preview.open)preview.close();
}
preview.addEventListener('close',()=>{if(!preview.open)clearPreview();});
$('filePreview').onclick=async()=>{
 const file=selectedFile();
 if(!file||file.is_dir||file.size>PREVIEW_LIMIT||paneBusy()||preview.open)return;
 clearPreview();previewFile=file;
 $('textPreviewName').textContent=file.name;
 $('textPreviewStatus').textContent='Loading preview…';
 preview.showModal();
 const live=()=>preview.open&&previewFile===file&&selectedFile()===file;
 try{
  const result=await sftp('preview',{path:remoteJoin(file.path,file.name)});
  if(!live())return;
  if(typeof result.text!=='string'||result.text.length>PREVIEW_LIMIT)throw Error('Invalid preview');
  $('textPreviewSource').value=result.text;
  $('textPreviewContent').hidden=false;
  $('textPreviewStatus').textContent=result.text?'':'This file is empty.';
 }catch(error){
  if(!live())return;
  $('textPreviewStatus').textContent=error.status===413?'This file is too large to preview. Download it instead.':
   error.status===415?'This file is not supported for text preview. Download it instead.':'Could not load this preview.';
 }
};
$('fileRename').onclick=async()=>{const file=selectedFile();if(!file||paneBusy())return;const name=await UI.input('Rename','Choose a new name for '+file.name,file.name);if(file!==selectedFile())return notice('Connection or directory changed; try again.',true);if(!validName(name)||name===file.name)return;try{await sftp('rename',{path:remoteJoin(file.path,file.name),to:remoteJoin(file.path,name)});if(currentContext(file.context))await browse();}catch(e){if(currentContext(file.context))notice(e.message,true);}};
$('fileDelete').onclick=async()=>{
 const items=[...chosen.values()],context=captureContext();if(!items.length||!currentContext(context)||paneBusy())return;
 const label=items.length===1?'Delete '+items[0].name+'?':'Delete '+items.length+' entries?';
 if(!await UI.confirm(label,'Remove '+items.map(f=>f.name).join(', ')+'. Only files and empty directories; cannot be undone.'))return;
 if(!currentContext(context)||items.length!==chosen.size||items.some(f=>chosen.get(f.name)!==f))return notice('Selection or directory changed; try again.',true);
 let done=0,failure='';
 for(const file of items){if(!currentContext(context)){failure='Context changed';break;}try{await sftp('remove',{path:remoteJoin(file.path,file.name),is_dir:file.is_dir});done++;}catch(e){failure=e.message;break;}}
 if(currentContext(context)){await browse();notice(failure?'Deleted '+done+' of '+items.length+': '+failure:'Deleted '+done+' '+(done===1?'entry':'entries'),!!failure);}
};
function renderCrumbs(context){
 if(!currentContext(context))return;
 renderFileCrumbs(context.dir,target=>{
  if(!currentContext(context)||paneBusy())return;
  $('remoteDir').value=target;void browse();
 });
}
function renderListing(){
 if(!listing||!currentContext(listing.context))return;
 renderFileTable(listing.entries,chosen,$('sftpHidden').getAttribute('aria-pressed')==='true',sort,{
  select:setFileSelection,
  changeSort:column=>{sort=sort===column?(column==='name'?'name-desc':'size-asc'):column;setFileSelection(null);renderListing();},
  toggle:toggleFile,
  open:file=>{setFileSelection(file);openFile();}
 });
 syncSelection();
}
async function browse(uploadMessage='',cleanupPending=false){
 const context=captureContext();if(!context)return;
 uploadResult(uploadMessage,false,cleanupPending);
 const selected=context.session,requested=context.dir;
 const previous=requests.pendingFor(selected);
 if(previous){
  $('files').replaceChildren(node('p','Waiting for the current file operation…'));
  try{await previous.done;}catch{/* The initiating operation owns its error. */}
  if(!currentContext(context))return;
  if(requests.pendingFor(selected))return;
 }
 const sequence=++state.browseSequence;listing=null;setFileSelection(null);renderCrumbs(captureContext());
 try{
  $('files').replaceChildren(node('p','Loading files…'));
  const result=await sftp('list');if(sequence!==state.browseSequence||selected!==connectedTab()?.sessionId||requested!==$('remoteDir').value)return;
  $('remoteDir').value=result.path;const context=captureContext();if(!context)return;
  loadedDir=result.path;
  listing={context,entries:result.entries.filter(entry=>validName(entry.name)).map(entry=>({...entry,path:result.path,context}))};
  renderCrumbs(context);renderListing();notice('Files: '+result.path);
 }catch(error){if(sequence!==state.browseSequence||selected!==connectedTab()?.sessionId||requested!==$('remoteDir').value)return;$('files').replaceChildren(node('p','Could not load directory: '+error.message));notice('SFTP: '+error.message,true);}
}
async function download(name){
 const context=captureContext();if(!context||!validName(name))return;
 try{const data=await sftp('download',{path:remoteJoin(context.dir,name)});if(!currentContext(context))return;
  const binary=atob(data.data),bytes=new Uint8Array(binary.length);
  for(let i=0;i<binary.length;i++)bytes[i]=binary.charCodeAt(i);
  const url=URL.createObjectURL(new Blob([bytes],{type:'application/octet-stream'}));
  const a=node('a');a.href=url;a.download=data.filename;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
 }catch(e){if(currentContext(context))notice(e.message,e.message!=='File transfer cancelled');}
}
$('fileEditPath').onclick=async()=>{
 const context=captureContext();if(!context||paneBusy())return;
 const dir=await UI.input('Remote directory','Enter a remote directory path.',context.dir);
 if(dir&&currentContext(context)&&!paneBusy())navigateTo(dir);
};
function navigateTo(dir){if(!captureContext()||paneBusy())return;$('remoteDir').value=dir;void browse();}
const bashDirectoryHook=`__gateway_osc7() {
  python3 -c 'import os, urllib.parse; print("\\033]7;file://" + urllib.parse.quote_from_bytes(os.getcwdb()) + "\\007", end="")'
}
if [[ " \${PROMPT_COMMAND[*]} " != *" __gateway_osc7 "* ]]; then
  PROMPT_COMMAND+=(__gateway_osc7)
fi`;
$('sftpSync').onclick=()=>{
 if(!captureContext()||paneBusy()||chosen.size||document.querySelector('dialog[open]'))return;
 const dir=connectedTab().cwd;
 if(!dir)return UI.readOnlyText(bashDirectoryHook,'Set up terminal directory sync',
  'No OSC 7 directory received. For Bash 5.1+ with Python 3, copy and run this in the remote terminal, then retry sync. To keep it after reconnecting, add the same block to ~/.bashrc. For other shells, use Edit remote path.',
  'Bash directory hook');
 navigateTo(dir);
};
$('sftpHome').addEventListener('click',()=>navigateTo('.'));
$('sftpReload').addEventListener('click',()=>navigateTo(loadedDir));
$('sftpHidden').addEventListener('click',()=>{
 if(!captureContext()||paneBusy())return;
 const toggle=$('sftpHidden');
 toggle.setAttribute('aria-pressed',String(toggle.getAttribute('aria-pressed')!=='true'));
 setFileSelection(null);renderListing();
});
$('sftpParent').addEventListener('click',()=>navigateTo(remoteJoin($('remoteDir').value,'..')));
$('mkdir').addEventListener('click',async()=>{
 const context=listing?.context;
 if(!currentContext(context)||$('mkdir').disabled)return;
 const name=await UI.input('New folder','Create a folder in '+context.dir);
 if(!currentContext(context)||listing?.context!==context||paneBusy())return notice('Connection or path changed; try again.',true);
 if(!validName(name))return;
 try{await sftp('mkdir',{path:remoteJoin(context.dir,name)});if(currentContext(context))await browse();}catch(e){if(currentContext(context))notice(e.message,true);}
});
let pickerContext=null;
$('upload').addEventListener('click',()=>{if(!$('upload').disabled){pickerContext=listing?.context;$('uploadFile').click();}});
$('uploadFile').addEventListener('change',async()=>{
 const file=$('uploadFile').files[0],context=pickerContext;pickerContext=null;$('uploadFile').value='';if(!file)return;
 if(!currentContext(context)||listing?.context!==context||!validName(file.name))return notice('Connection or directory changed; retry the upload.',true);
 if(paneBusy())return;
 if(file.size>MAX_TRANSFER_BYTES){
  const message='File too large. Limit: 8 MiB per file. '+file.name+' ('+file.size.toLocaleString()+' bytes) was not uploaded.';
  uploadResult(message,true);notice(message,true);return;
 }
 uploadResult();
 preparing={context,label:'Preparing '+file.name+'…'};
 let dispatched=false;
 updateFileControls();
 try{
  const arr=new Uint8Array(await file.arrayBuffer());let binary='';
  for(let i=0;i<arr.length;i+=8192)binary+=String.fromCharCode(...arr.subarray(i,i+8192));
  if(!currentContext(context))return notice('Connection or directory changed; retry the upload.',true);
  preparing=null;dispatched=true;
  const result=await sftp('upload',{path:remoteJoin(context.dir,file.name),data:btoa(binary)});
  if(!currentContext(context))return;
  if(result?.ok!==true)throw Error('Upload acknowledgement missing');
  if(result.cleanup_pending===true){
   await browse('Uploaded successfully. Staging file cleanup is pending. Check the destination before removing any temporary file. Do not upload again. File: '+file.name,true);
  }else await browse('Uploaded '+file.name+' ('+fileSize(file.size)+')');
 }catch(e){
  if(currentContext(context)){
   const cancelled=e.message==='File transfer cancelled';
   const uncertain=dispatched&&(!e.status||e.message.startsWith('Upload outcome unknown.')||/^HTTP (?:5\d\d)$/.test(e.message)||e.message==='Internal server error');
   const message=uncertain?'Upload outcome unknown. Refresh and inspect the destination before retrying. File: '+file.name:cancelled?e.message:'Upload failed: '+e.message;
   uploadResult(message,!cancelled&&!uncertain,uncertain);notice(message,!cancelled);
  }
 }finally{
  if(preparing?.context===context){preparing=null;updateFileControls();}
 }
});

export {setFileSelection,browse,resetFilePane,updateFileControls};
