import {$,node} from '../shared/dom.mjs';
import {UI} from '../shared/dialog.mjs';
import {state,notice,api} from './state.mjs';
import {connectedTab} from './shell.mjs';
import {load} from './explorer.mjs';

function remoteJoin(dir,name){
 if(name==='..'){if(dir==='/'||dir==='.')return dir==='/'?'/':'..';if(/^(?:\.\.\/)*\.\.$/.test(dir))return dir+'/..';return dir.replace(/\/?[^/]+\/?$/,'')||(dir.startsWith('/')?'/':'.');}
 if(dir==='.'||dir==='')return name;
 return (dir.endsWith('/')?dir:dir+'/')+name;
}
// A context is valid only for the same open pane, session, directory and generation.
// Switching away and back must not revive an earlier dialog or file picker.
function captureContext(){const tab=connectedTab();return tab&&state.filesOpen&&state.fileSession===tab.sessionId?{session:tab.sessionId,dir:$('remoteDir').value,generation:state.browseSequence}:null;}
function currentContext(context){const live=captureContext();return !!(context&&live&&context.session===live.session&&context.dir===live.dir&&context.generation===live.generation);}
const validName=name=>typeof name==='string'&&!!name&&name!=='.'&&name!=='..'&&!/[\/\0\r\n]/.test(name);
async function sftp(action,extra={}){
 const tab=connectedTab();if(!tab||!state.filesOpen||state.fileSession!==tab.sessionId)throw Error('Connect to a host and open Files first');
 return api('/api/sftp/'+action,{identity_id:tab.identity,session_id:tab.sessionId,path:$('remoteDir').value,...extra});
}
function fileSize(n){if(n<1024)return n+' B';if(n<1024*1024)return (n/1024).toFixed(1)+' KiB';return (n/(1024*1024)).toFixed(1)+' MiB';}
function setFileSelection(file){
 state.fileSelection=file;const enabled=!!file;
 for(const id of ['fileOpen','fileRename','fileDelete'])$(id).disabled=!enabled;
 $('fileOpen').textContent=file&&!file.is_dir?'Download':'Open';
 $('fileSelection').textContent=file?file.name+(file.is_dir?' · Folder':' · '+fileSize(file.size)):'No file selected';
 for(const row of $('files').querySelectorAll('tr[data-file]')){const active=row.dataset.file===file?.name;row.classList.toggle('selected-file',active);row.querySelector('button')?.setAttribute('aria-pressed',String(active));}
}
function selectedFile(){const file=state.fileSelection;return file&&currentContext(file.context)?file:null;}
function openFile(){const file=selectedFile();if(!file)return;if(file.is_dir){$('remoteDir').value=remoteJoin(file.path,file.name);void browse();}else void download(file.name);}
$('fileOpen').onclick=openFile;
$('fileRename').onclick=async()=>{const file=selectedFile();if(!file)return;const name=await UI.input('Rename','Choose a new name for '+file.name,file.name);if(file!==selectedFile())return notice('Connection or directory changed; try again.',true);if(!validName(name)||name===file.name)return;try{await sftp('rename',{path:remoteJoin(file.path,file.name),to:remoteJoin(file.path,name)});if(currentContext(file.context))await browse();}catch(e){if(currentContext(file.context))notice(e.message,true);}};
$('fileDelete').onclick=async()=>{const file=selectedFile();if(!file)return;if(!await UI.confirm('Delete '+file.name+'?','This removes the remote file or empty directory. It cannot be undone.'))return;if(file!==selectedFile())return notice('Connection or directory changed; try again.',true);try{await sftp('remove',{path:remoteJoin(file.path,file.name),is_dir:file.is_dir});if(currentContext(file.context))await browse();}catch(e){if(currentContext(file.context))notice(e.message,true);}};
async function browse(){
 const selected=connectedTab()?.sessionId,requested=$('remoteDir').value,sequence=++state.browseSequence;setFileSelection(null);
 try{
  $('files').replaceChildren(node('p','Loading files…'));
  const result=await sftp('list');if(sequence!==state.browseSequence||selected!==connectedTab()?.sessionId||requested!==$('remoteDir').value)return;
  const root=$('files');root.replaceChildren();$('remoteDir').value=result.path;
  const table=node('table'),head=node('tr');
  for(const label of ['Name','Type','Size'])head.append(node('th',label));table.append(head);
  for(const entry of result.entries.sort((a,b)=>Number(b.is_dir)-Number(a.is_dir)||a.name.localeCompare(b.name))){
   if(!validName(entry.name))continue;
   const file={...entry,session:selected,path:result.path,context:captureContext()};
   const tr=node('tr'),name=node('td'),filename=node('button');tr.dataset.file=file.name;
   filename.className='file-name';filename.type='button';filename.setAttribute('aria-pressed','false');
   const icon=node('span');icon.className='file-symbol '+(file.is_dir?'folder-symbol':'document-symbol');icon.setAttribute('aria-hidden','true');
   filename.append(icon,node('span',file.name));filename.title=file.name;filename.addEventListener('click',()=>setFileSelection(file));filename.addEventListener('dblclick',()=>{setFileSelection(file);openFile();});filename.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();setFileSelection(file);openFile();}});
   tr.addEventListener('click',e=>{if(!e.target.closest('button'))setFileSelection(file);});
   name.append(filename);tr.append(name,node('td',file.is_dir?'Folder':'File'),node('td',file.is_dir?'—':fileSize(file.size)));table.append(tr);
  }
  if(!result.entries.length)root.append(node('p','This directory is empty.'));
  root.append(table);notice('Files: '+result.path);
 }catch(error){if(sequence!==state.browseSequence||selected!==connectedTab()?.sessionId||requested!==$('remoteDir').value)return;$('files').replaceChildren(node('p','Could not load directory: '+error.message));notice('SFTP: '+error.message,true);}
}
async function download(name){
 const context=captureContext();if(!context||!validName(name))return;
 try{const data=await sftp('download',{path:remoteJoin(context.dir,name)});if(!currentContext(context))return;
  const binary=atob(data.data),bytes=new Uint8Array(binary.length);
  for(let i=0;i<binary.length;i++)bytes[i]=binary.charCodeAt(i);
  const url=URL.createObjectURL(new Blob([bytes],{type:'application/octet-stream'}));
  const a=node('a');a.href=url;a.download=data.filename;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
 }catch(e){if(currentContext(context))notice(e.message,true);}
}
$('remoteDir').addEventListener('input',()=>{state.browseSequence++;setFileSelection(null);$('files').replaceChildren(node('p','Press Enter or Go to load this directory.'));});
$('remoteDir').addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();void browse();}});
$('sftpGo').addEventListener('click',()=>void browse());$('sftpReload').addEventListener('click',()=>void browse());
$('sftpParent').addEventListener('click',()=>{$('remoteDir').value=remoteJoin($('remoteDir').value,'..');void browse();});
$('mkdir').addEventListener('click',async()=>{
 const context=captureContext();if(!context)return;const name=await UI.input('New folder','Create a folder in '+context.dir);if(!currentContext(context))return notice('Connection or path changed; try again.',true);if(!validName(name))return;
 try{await sftp('mkdir',{path:remoteJoin(context.dir,name)});if(currentContext(context))await browse();}catch(e){if(currentContext(context))notice(e.message,true);}
});
let pickerContext=null;
$('upload').addEventListener('click',()=>{if(!$('upload').disabled){pickerContext=captureContext();$('uploadFile').click();}});
$('uploadFile').addEventListener('change',async()=>{
 const file=$('uploadFile').files[0],context=pickerContext;pickerContext=null;$('uploadFile').value='';if(!file)return;
 if(!currentContext(context)||!validName(file.name))return notice('Connection or directory changed; retry the upload.',true);
 if(file.size>8*1024*1024)return notice('File limit: 8 MiB');
 try{
  const arr=new Uint8Array(await file.arrayBuffer());let binary='';
  for(let i=0;i<arr.length;i+=8192)binary+=String.fromCharCode(...arr.subarray(i,i+8192));
  if(!currentContext(context))return notice('Connection or directory changed; retry the upload.',true);
  await sftp('upload',{path:remoteJoin(context.dir,file.name),data:btoa(binary)});
  if(currentContext(context)){notice('Uploaded '+file.name);await browse();}
 }catch(e){if(currentContext(context))notice(e.message,true);}
});

export {setFileSelection,browse};
