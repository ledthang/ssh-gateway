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
function selectedFile(){const file=state.fileSelection;return file&&file.session===connectedTab()?.sessionId&&file.path===$('remoteDir').value?file:null;}
function openFile(){const file=selectedFile();if(!file)return;if(file.is_dir){$('remoteDir').value=remoteJoin(file.path,file.name);void browse();}else void download(file.name);}
$('fileOpen').onclick=openFile;
$('fileRename').onclick=async()=>{const file=selectedFile();if(!file)return;const name=await UI.input('Rename','Choose a new name for '+file.name,file.name);if(file!==selectedFile())return notice('Connection or directory changed; try again.',true);if(!name||name===file.name||name.includes('/')||name.includes('\0'))return;try{await sftp('rename',{path:remoteJoin(file.path,file.name),to:remoteJoin(file.path,name)});await browse();}catch(e){notice(e.message,true);}};
$('fileDelete').onclick=async()=>{const file=selectedFile();if(!file)return;if(!await UI.confirm('Delete '+file.name+'?','This removes the remote file or empty directory. It cannot be undone.'))return;if(file!==selectedFile())return notice('Connection or directory changed; try again.',true);try{await sftp('remove',{path:remoteJoin(file.path,file.name),is_dir:file.is_dir});await browse();}catch(e){notice(e.message,true);}};
async function browse(){
 const selected=connectedTab()?.sessionId,requested=$('remoteDir').value,sequence=++state.browseSequence;setFileSelection(null);
 try{
  $('files').replaceChildren(node('p','Loading files…'));
  const result=await sftp('list');if(sequence!==state.browseSequence||selected!==connectedTab()?.sessionId||requested!==$('remoteDir').value)return;
  const root=$('files');root.replaceChildren();$('remoteDir').value=result.path;
  const table=node('table'),head=node('tr');
  for(const label of ['Name','Type','Size'])head.append(node('th',label));table.append(head);
  for(const entry of result.entries.sort((a,b)=>Number(b.is_dir)-Number(a.is_dir)||a.name.localeCompare(b.name))){
   const file={...entry,session:selected,path:result.path};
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
 try{
  const selected=connectedTab()?.sessionId,dir=$('remoteDir').value;const data=await sftp('download',{path:remoteJoin(dir,name)});if(selected!==connectedTab()?.sessionId||!state.filesOpen||dir!==$('remoteDir').value)return;
  const binary=atob(data.data),bytes=new Uint8Array(binary.length);
  for(let i=0;i<binary.length;i++)bytes[i]=binary.charCodeAt(i);
  const url=URL.createObjectURL(new Blob([bytes],{type:'application/octet-stream'}));
  const a=node('a');a.href=url;a.download=data.filename;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
 }catch(e){notice(e.message,true);}
}
$('remoteDir').addEventListener('input',()=>{state.browseSequence++;setFileSelection(null);});
$('remoteDir').addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();void browse();}});
$('sftpGo').addEventListener('click',()=>void browse());$('sftpReload').addEventListener('click',()=>void browse());
$('sftpParent').addEventListener('click',()=>{$('remoteDir').value=remoteJoin($('remoteDir').value,'..');void browse();});
$('mkdir').addEventListener('click',async()=>{
 const selected=connectedTab()?.sessionId,dir=$('remoteDir').value;const name=await UI.input('New folder','Create a folder in '+dir);if(!state.filesOpen||selected!==connectedTab()?.sessionId||dir!==$('remoteDir').value)return notice('Connection or path changed; try again.',true);if(!name||name.includes('/')||name.includes('\0'))return;
 try{await sftp('mkdir',{path:remoteJoin($('remoteDir').value,name)});await browse();}catch(e){notice(e.message,true);}
});
$('upload').addEventListener('click',()=>{if(!$('upload').disabled)$('uploadFile').click();});
$('uploadFile').addEventListener('change',async()=>{
 const file=$('uploadFile').files[0],selected=connectedTab()?.sessionId,dir=$('remoteDir').value;$('uploadFile').value='';if(!file)return;
 if(file.size>8*1024*1024)return notice('File limit: 8 MiB');
 try{
  const arr=new Uint8Array(await file.arrayBuffer());let binary='';
  for(let i=0;i<arr.length;i+=8192)binary+=String.fromCharCode(...arr.subarray(i,i+8192));
  if(!state.filesOpen||selected!==connectedTab()?.sessionId||dir!==$('remoteDir').value)return notice('Connection or directory changed; retry the upload.',true);
  await sftp('upload',{path:remoteJoin(dir,file.name),data:btoa(binary)});
  notice('Uploaded '+file.name);await browse();
 }catch(e){notice(e.message,true);}
});

export {setFileSelection,browse};
