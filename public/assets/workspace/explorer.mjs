import {UI} from '../shared/dialog.mjs';
import {$,node} from '../shared/dom.mjs';
import {GatewayAuth} from '../shared/auth.mjs';
import {state,notice,api,identity,hostFor} from './state.mjs';
import {showView,updateSelection} from './shell.mjs';
import {activate,createTab,closeTab} from './terminal.mjs';
import {openRecovery} from './recovery.mjs';
import {openHostSettings} from './host-settings.mjs';

async function load(){
 const result=await api('/api/workspace/state');state.hosts=result.hosts;state.identities=result.identities;
 const grant=result.enrollment,claim=$('claimServer');
 claim.hidden=!grant;
 claim.onclick=grant?async()=>{
  try{
   const name=await UI.input('Add server',grant.username+'@'+grant.address+' port '+grant.port+'. This creates a disabled draft and uses your one-time permission.');
   if(!name)return;
   const created=await api('/api/enrollment/claim',{name,id:grant.id});
   await load();await openHostSettings(created.id,load);
  }catch(e){notice(e.message,true);}
 }:null;
 const folders=[...new Set(state.hosts.map(h=>h.folder).filter(Boolean))].sort();
 const selected=$('groups').value;$('groups').replaceChildren(new Option('All folders',''));
 for(const folder of folders)$('groups').add(new Option(folder,folder));
 $('groups').value=folders.includes(selected)?selected:'';
 for(const [id,tab] of state.tabs)if(!state.identities.some(i=>i.id===tab.identity&&i.enabled&&i.capabilities.includes('ssh:connect')&&hostFor(i.host_id)?.enabled))closeTab(id);
 updateSelection();renderHosts();
}
function selectIdentity(id){
 state.selected=id;
 for(const row of $('hostList').querySelectorAll('.host-row')){const selected=Number(row.dataset.identity)===id;row.classList.toggle('selected',selected);row.querySelector('.identity').setAttribute('aria-pressed',String(selected));}
}
function connectIdentity(id){
 const account=state.identities.find(i=>i.id===id);if(!account?.enabled||!account.capabilities.includes('ssh:connect')||!hostFor(account.host_id)?.enabled)return notice('Terminal access not granted.',true);
 const existing=[...state.tabs].find(([,t])=>t.identity===id&&['Connecting','Connected'].includes(t.status));
 if(existing){showView('terminal');activate(existing[0]);return;}
 const previous=[...state.tabs].find(([,t])=>t.identity===id);
 if(previous)closeTab(previous[0]);
 selectIdentity(id);void createTab();
}
function renderHosts(){
 const wrap=$('hostList');wrap.replaceChildren();
 const query=$('filter').value.trim().toLowerCase(),group=$('groups').value,onlyFavorites=$('favorites').checked;
 const hosts=state.hosts.filter(h=>(!group||h.folder===group)&&(!onlyFavorites||h.favorite)).sort((a,b)=>Number(b.favorite)-Number(a.favorite)||a.name.localeCompare(b.name));
 const folders=new Map();
 for(const h of hosts){
  const matches=state.identities.filter(i=>i.host_id===h.id&&[h.name,h.address,h.folder,i.username].join(' ').toLowerCase().includes(query));
  if(!matches.length&&!(h.can_manage&&[h.name,h.address,h.folder].join(' ').toLowerCase().includes(query)))continue;
  const name=h.folder||'Ungrouped';if(!folders.has(name))folders.set(name,[]);
  folders.get(name).push(...(matches.length?matches.map(i=>({h,i})):[{h,i:null}]));
 }
 $('connectionCount').textContent=[...folders.values()].reduce((n,items)=>n+items.filter(x=>x.i).length,0)+' accounts';
 $('toggleFolders').disabled=!!query||!folders.size;
 if(!folders.size){const p=node('p',state.hosts.length?'No matching SSH accounts.':'No connections configured.');p.className='muted';p.style.padding='12px';wrap.append(p);return;}
 for(const [folder,items] of [...folders].sort((a,b)=>a[0].localeCompare(b[0]))){
  const details=node('details');details.className='folder';details.dataset.folder=folder;details.open=!!query||!state.collapsed.has(folder);const summary=node('summary');const name=node('span',folder),count=node('span',items.filter(x=>x.i).length);name.className='folder-name';count.className='folder-count';summary.append(name,count);details.append(summary);
  details.addEventListener('toggle',()=>{if(query||!details.isConnected)return;if(details.open)state.collapsed.delete(folder);else state.collapsed.add(folder);updateFolderButton();});
  let lastHost=null,hostGroup=null;
  for(const {h,i} of items){
   if(lastHost!==h.id){
    lastHost=h.id;const multi=items.filter(entry=>entry.h.id===h.id).length>1;
    hostGroup=node(multi?'details':'div');hostGroup.className='host-group';
    if(multi){hostGroup.open=!!query||!state.collapsedHosts.has(h.id);const groupNode=hostGroup;groupNode.addEventListener('toggle',()=>{if(query||!groupNode.isConnected)return;if(groupNode.open)state.collapsedHosts.delete(h.id);else state.collapsedHosts.add(h.id);});}
    const header=node(multi?'summary':'div');header.className='host-group-heading';
    const title=node('strong',h.name),address=node('span',h.address+':'+h.port);address.className='muted';header.append(title,address);
    if(multi)header.setAttribute('aria-label',h.name+' SSH accounts');
    hostGroup.append(header);details.append(hostGroup);
    const actions=node('div');actions.className='host-group-actions';
    if(h.can_manage){const settings=node('button','Settings');settings.type='button';settings.className='quiet host-settings-link';settings.setAttribute('aria-label','Host Settings for '+h.name);settings.onclick=()=>void openHostSettings(h.id,load);actions.append(settings);}
    if(h.can_manage||h.enabled&&!h.suspended&&state.identities.some(account=>account.host_id===h.id&&account.enabled&&account.capabilities.includes('ssh:connect'))){
     const recovery=node('button','Recovery');recovery.type='button';recovery.className='quiet host-settings-link';recovery.setAttribute('aria-label','Recovery for '+h.name);recovery.onclick=()=>void openRecovery(h.id);actions.append(recovery);
    }
    if(actions.childElementCount)hostGroup.append(actions);
   }
   if(!i){const empty=node('p','No matching SSH accounts');empty.className='muted host-empty';hostGroup.append(empty);continue;}
   const row=node('div');row.className='host-row'+(state.selected===i.id?' selected':'');row.dataset.identity=String(i.id);
   const select=node('button');select.className='identity';select.type='button';select.setAttribute('aria-pressed',String(state.selected===i.id));select.disabled=!h.enabled||!i.enabled||!i.capabilities.includes('ssh:connect');
   const dot=node('span');dot.className='identity-dot'+([...state.tabs.values()].some(t=>t.identity===i.id&&t.status==='Connected')?' enabled':'');dot.setAttribute('aria-hidden','true');
   const label=node('span');label.className='label';label.append(node('span',i.username));select.append(dot,label);select.title=h.name+' / '+i.username;
   select.addEventListener('click',()=>connectIdentity(i.id));
   const star=node('button',h.favorite?'★':'☆');star.type='button';star.className='star';star.hidden=!h.can_manage;star.setAttribute('aria-label','Favorite '+h.name);star.setAttribute('aria-pressed',String(!!h.favorite));star.addEventListener('click',()=>void organize(h,!h.favorite,h.folder||''));
   row.append(select,star);hostGroup.append(row);
  }wrap.append(details);
 }
 updateFolderButton();
}
function updateFolderButton(){const groups=[...$('hostList').querySelectorAll('.folder')];$('toggleFolders').textContent=groups.some(g=>g.open)?'Collapse all':'Expand all';}
$('toggleFolders').onclick=()=>{const groups=[...$('hostList').querySelectorAll('.folder')],open=!groups.some(g=>g.open);for(const group of groups){group.open=open;if(open)state.collapsed.delete(group.dataset.folder);else state.collapsed.add(group.dataset.folder);}updateFolderButton();};
$('toggleExplorer').onclick=()=>{const app=document.querySelector('.app'),hidden=app.classList.toggle('explorer-hidden');$('toggleExplorer').setAttribute('aria-label',hidden?'Show connections':'Hide connections');$('toggleExplorer').setAttribute('aria-expanded',String(!hidden));};
async function organize(host,favorite,folder){
 try{await api('/api/hosts/organize',{id:host.id,favorite,folder});await load();notice('Host organization saved.')}
 catch(error){notice(error.message,true);}
}

$('filter').addEventListener('input',renderHosts);$('groups').addEventListener('change',renderHosts);$('favorites').addEventListener('change',renderHosts);
$('reload').addEventListener('click',()=>void load().catch(e=>notice(e.message)));
$('logout').addEventListener('click',()=>void GatewayAuth.logout());

export {load,selectIdentity,connectIdentity,renderHosts};
