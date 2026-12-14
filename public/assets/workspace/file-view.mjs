import {$,node} from '../shared/dom.mjs';
import {fileSize,visibleEntries} from './file-model.mjs';

// Rendering is side-effect free with respect to SSH. Every interaction is
// delegated to the controller, which checks current session and context.
export function renderFileCrumbs(dir,navigate){
 const nav=$('fileCrumbs');nav.replaceChildren();
 const absolute=dir.startsWith('/'),parts=dir.split('/').filter(s=>s&&s!=='.');
 let current=absolute?'/':'.';
 const add=(label,target)=>{
  const button=node('button',label);
  button.type='button';
  button.addEventListener('click',()=>navigate(target));
  nav.append(button);
 };
 add(absolute?'/':'.',current);
 for(const part of parts){
  current=current==='.'?part:current==='/'?'/'+part:current+'/'+part;
  nav.append(node('span','/'));add(part,current);
 }
}

export function renderFileSelection(chosen){
 const file=chosen.size===1?[...chosen.values()][0]:null;
 $('fileOpen').textContent=file&&!file.is_dir?'Download':'Open folder';
 $('fileDelete').textContent=chosen.size>1?'Delete ('+chosen.size+')':'Delete';
 $('fileSelection').textContent=chosen.size>1?chosen.size+' selected':file
  ?file.name+(file.is_dir?' · Folder':' · '+fileSize(file.size)):'No file selected';
 for(const row of $('files').querySelectorAll('tr[data-file]')){
  const active=chosen.has(row.dataset.file);
  row.classList.toggle('selected-file',active);
  row.querySelector('button')?.setAttribute('aria-pressed',String(active));
  const check=row.querySelector('input');if(check)check.checked=active;
 }
}

export function renderFileTable(entries,chosen,showHidden,{select,toggle,open}){
 const root=$('files');root.replaceChildren();
 const visible=visibleEntries(entries,$('fileSearch').value,$('fileSort').value,showHidden);
 const table=node('table'),head=node('tr'),selection=node('th');
 selection.setAttribute('aria-label','Selection');head.append(selection);
 for(const label of ['Name','Type','Size'])head.append(node('th',label));
 table.append(head);
 for(const file of visible){
  const row=node('tr'),name=node('td'),filename=node('button'),cell=node('td'),check=node('input');
  row.dataset.file=file.name;
  check.type='checkbox';check.setAttribute('aria-label','Select '+file.name);
  check.checked=chosen.has(file.name);
  check.addEventListener('change',()=>toggle(file,check.checked));cell.append(check);
  filename.className='file-name';filename.type='button';filename.setAttribute('aria-pressed','false');
  const icon=node('span');
  icon.className='file-symbol '+(file.is_dir?'folder-symbol':'document-symbol');
  icon.setAttribute('aria-hidden','true');
  filename.append(icon,node('span',file.name));filename.title=file.name;
  filename.addEventListener('click',()=>select(file));
  filename.addEventListener('dblclick',()=>open(file));
  filename.addEventListener('keydown',event=>{
   if(event.key==='Enter'){event.preventDefault();open(file);}
  });
  row.addEventListener('click',event=>{
   if(!event.target.closest('button,input'))select(file);
  });
  name.append(filename);
  row.append(cell,name,node('td',file.is_dir?'Folder':'File'),node('td',file.is_dir?'—':fileSize(file.size)));
  table.append(row);
 }
 if(!visible.length)root.append(node('p',entries.length?'No matching entries.':'This directory is empty.'));
 root.append(table);
}
