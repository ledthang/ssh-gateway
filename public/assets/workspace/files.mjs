import {$,node} from '../shared/dom.mjs';
import {UI} from '../shared/dialog.mjs';
import {state,notice,api} from './state.mjs';
import {connectedTab} from './shell.mjs';
let listing=null;
const chosen=new Map(),pending=new Map();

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
function updateFileControls(){
 const tab=connectedTab(),active=!!tab&&state.filesOpen&&state.view==='terminal',busy=active&&pending.get(tab.sessionId);
 for(const id of ['sftpReload','sftpParent','sftpGo','upload','mkdir','remoteDir','uploadFile','fileSearch','fileSort'])$(id).disabled=!active||!!busy;
 $('fileProgress').hidden=!busy;$('fileActivity').textContent=busy||'';
 const selected=chosen.size===1?[...chosen.values()][0]:null,valid=active&&!busy&&!!selected&&currentContext(selected.context);
 $('fileOpen').disabled=!valid;$('fileRename').disabled=!valid;$('fileDelete').disabled=!active||!!busy||!chosen.size||![...chosen.values()].every(f=>currentContext(f.context));
}
async function sftp(action,extra={}){
 const tab=connectedTab(),context=captureContext();if(!tab||!context)throw Error('Connect to a host and open Files first');
 if(pending.has(tab.sessionId))throw Error('File operation already running');
 const labels={list:'Loading directory…',download:'Downloading…',upload:'Uploading…',rename:'Renaming…',remove:'Deleting…',mkdir:'Creating folder…'};
 pending.set(tab.sessionId,labels[action]||'Working…');updateFileControls();
 try{return await api('/api/sftp/'+action,{identity_id:tab.identity,session_id:tab.sessionId,path:context.dir,...extra});}
 finally{pending.delete(tab.sessionId);updateFileControls();}
}
function fileSize(n){if(n<1024)return n+' B';if(n<1024*1024)return (n/1024).toFixed(1)+' KiB';return (n/(1024*1024)).toFixed(1)+' MiB';}
function syncSelection(){
 const file=chosen.size===1?[...chosen.values()][0]:null;state.fileSelection=file;
 $('fileOpen').textContent=file&&!file.is_dir?'Download':'Open';
 $('fileDelete').textContent=chosen.size>1?'Delete ('+chosen.size+')':'Delete';
 $('fileSelection').textContent=chosen.size>1?chosen.size+' selected':file?file.name+(file.is_dir?' · Folder':' · '+fileSize(file.size)):'No file selected';
 for(const row of $('files').querySelectorAll('tr[data-file]')){const active=chosen.has(row.dataset.file);row.classList.toggle('selected-file',active);row.querySelector('button')?.setAttribute('aria-pressed',String(active));const check=row.querySelector('input');if(check)check.checked=active;}
 updateFileControls();
}
function setFileSelection(file){chosen.clear();if(file&&currentContext(file.context))chosen.set(file.name,file);syncSelection();}
function resetFilePane(){listing=null;chosen.clear();$('fileSearch').value='';$('fileSort').value='name';$('fileCrumbs').replaceChildren();syncSelection();}
function toggleFile(file,checked){if(!currentContext(file.context))return;if(checked){if(chosen.size>=20&&!chosen.has(file.name)){notice('Select at most 20 entries',true);syncSelection();return;}chosen.set(file.name,file);}else chosen.delete(file.name);syncSelection();}
function selectedFile(){const file=state.fileSelection;return file&&currentContext(file.context)?file:null;}
function openFile(){const file=selectedFile();if(!file)return;if(file.is_dir){$('remoteDir').value=remoteJoin(file.path,file.name);void browse();}else void download(file.name);}
$('fileOpen').onclick=openFile;
$('fileRename').onclick=async()=>{const file=selectedFile();if(!file)return;const name=await UI.input('Rename','Choose a new name for '+file.name,file.name);if(file!==selectedFile())return notice('Connection or directory changed; try again.',true);if(!validName(name)||name===file.name)return;try{await sftp('rename',{path:remoteJoin(file.path,file.name),to:remoteJoin(file.path,name)});if(currentContext(file.context))await browse();}catch(e){if(currentContext(file.context))notice(e.message,true);}};
$('fileDelete').onclick=async()=>{
 const items=[...chosen.values()],context=captureContext();if(!items.length||!currentContext(context))return;
 const label=items.length===1?'Delete '+items[0].name+'?':'Delete '+items.length+' entries?';
 if(!await UI.confirm(label,'Remove '+items.map(f=>f.name).join(', ')+'. Only files and empty directories; cannot be undone.'))return;
 if(!currentContext(context)||items.length!==chosen.size||items.some(f=>chosen.get(f.name)!==f))return notice('Selection or directory changed; try again.',true);
 let done=0,failure='';
 for(const file of items){if(!currentContext(context)){failure='Context changed';break;}try{await sftp('remove',{path:remoteJoin(file.path,file.name),is_dir:file.is_dir});done++;}catch(e){failure=e.message;break;}}
 if(currentContext(context)){await browse();notice(failure?'Deleted '+done+' of '+items.length+': '+failure:'Deleted '+done+' '+(done===1?'entry':'entries'),!!failure);}
};
function renderCrumbs(context){
 const nav=$('fileCrumbs');nav.replaceChildren();if(!currentContext(context))return;
 const absolute=context.dir.startsWith('/'),parts=context.dir.split('/').filter(s=>s&&s!=='.');
 let current=absolute?'/':'.';
 const add=(label,target)=>{const b=node('button',label);b.type='button';b.addEventListener('click',()=>{if(!currentContext(context)||pending.has(context.session))return;$('remoteDir').value=target;void browse();});nav.append(b);};
 add(absolute?'/':'.',current);
 for(const part of parts){current=current==='.'?part:current==='/'?'/'+part:current+'/'+part;nav.append(node('span','/'));add(part,current);}
}
function renderListing(){
 if(!listing||!currentContext(listing.context))return;
 const {context,entries}=listing,root=$('files');root.replaceChildren();
 const filter=$('fileSearch').value.toLowerCase(),sort=$('fileSort').value;
 const compare=(a,b)=>sort==='size'?b.size-a.size||a.name.localeCompare(b.name):sort==='modified'?b.mtime-a.mtime||a.name.localeCompare(b.name):sort==='name-desc'?b.name.localeCompare(a.name):a.name.localeCompare(b.name);
 const visible=entries.filter(f=>f.name.toLowerCase().includes(filter)).sort((a,b)=>Number(b.is_dir)-Number(a.is_dir)||compare(a,b));
 const table=node('table'),head=node('tr');const selection=node('th');selection.setAttribute('aria-label','Selection');head.append(selection);
 for(const label of ['Name','Type','Size'])head.append(node('th',label));table.append(head);
 for(const file of visible){
  const tr=node('tr'),name=node('td'),filename=node('button'),checkCell=node('td'),check=node('input');tr.dataset.file=file.name;
  check.type='checkbox';check.setAttribute('aria-label','Select '+file.name);check.checked=chosen.has(file.name);check.addEventListener('change',()=>toggleFile(file,check.checked));checkCell.append(check);
  filename.className='file-name';filename.type='button';filename.setAttribute('aria-pressed','false');
  const icon=node('span');icon.className='file-symbol '+(file.is_dir?'folder-symbol':'document-symbol');icon.setAttribute('aria-hidden','true');
  filename.append(icon,node('span',file.name));filename.title=file.name;filename.addEventListener('click',()=>setFileSelection(file));filename.addEventListener('dblclick',()=>{setFileSelection(file);openFile();});filename.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();setFileSelection(file);openFile();}});
  tr.addEventListener('click',e=>{if(!e.target.closest('button,input'))setFileSelection(file);});
  name.append(filename);tr.append(checkCell,name,node('td',file.is_dir?'Folder':'File'),node('td',file.is_dir?'—':fileSize(file.size)));table.append(tr);
 }
 if(!visible.length)root.append(node('p',entries.length?'No matching entries.':'This directory is empty.'));
 root.append(table);syncSelection();
}
async function browse(){
 const selected=connectedTab()?.sessionId,requested=$('remoteDir').value;
 if(!selected||pending.has(selected))return;
 const sequence=++state.browseSequence;listing=null;$('fileCrumbs').replaceChildren();setFileSelection(null);
 try{
  $('files').replaceChildren(node('p','Loading files…'));
  const result=await sftp('list');if(sequence!==state.browseSequence||selected!==connectedTab()?.sessionId||requested!==$('remoteDir').value)return;
  $('remoteDir').value=result.path;const context=captureContext();if(!context)return;
  listing={context,entries:result.entries.filter(entry=>validName(entry.name)).map(entry=>({...entry,path:result.path,context}))};
  renderCrumbs(context);renderListing();notice('Files: '+result.path);
 }catch(error){if(sequence!==state.browseSequence||selected!==connectedTab()?.sessionId||requested!==$('remoteDir').value)return;$('files').replaceChildren(node('p','Could not load directory: '+error.message));notice('SFTP: '+error.message,true);}
}
$('fileSearch').addEventListener('input',()=>{setFileSelection(null);renderListing();});
$('fileSort').addEventListener('change',()=>{setFileSelection(null);renderListing();});
async function download(name){
 const context=captureContext();if(!context||!validName(name))return;
 try{const data=await sftp('download',{path:remoteJoin(context.dir,name)});if(!currentContext(context))return;
  const binary=atob(data.data),bytes=new Uint8Array(binary.length);
  for(let i=0;i<binary.length;i++)bytes[i]=binary.charCodeAt(i);
  const url=URL.createObjectURL(new Blob([bytes],{type:'application/octet-stream'}));
  const a=node('a');a.href=url;a.download=data.filename;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
 }catch(e){if(currentContext(context))notice(e.message,true);}
}
$('remoteDir').addEventListener('input',()=>{state.browseSequence++;listing=null;$('fileCrumbs').replaceChildren();setFileSelection(null);$('files').replaceChildren(node('p','Press Enter or Go to load this directory.'));});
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

export {setFileSelection,browse,resetFilePane,updateFileControls};
