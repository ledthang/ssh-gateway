import {$,text} from '../shared/dom.mjs';
import {UI} from '../shared/dialog.mjs';
import {adminState,notify,api} from './state.mjs';
import {views,agentLabel,updatePage,navigate,applyFilter} from './navigation.mjs';
import {closeEditor,openEditor} from './editors.mjs';
import {schema,button,createTable,section} from './tables.mjs';
import {identityLabel,refreshChoices} from './choices.mjs';
import {managedAction} from './managed.mjs';
import {accountName,renderAccess,refreshIdentities,refreshKeys} from './accounts.mjs';
import {loadReviewer} from './reviewer.mjs';
import {loadDiscord} from './discord.mjs';

async function action(route,data){
 try{
  const value=await api(route,data);closeEditor();
  if(value?.token||value?.password)await UI.secret(value.token||value.password,value.token?'API key created':'Temporary password');
  await refresh();
  if(route==='/api/hosts'&&value.id){navigate('hosts/'+value.id);openEditor('identityForm',{host_id:value.id,username:''});notify('Host created. Add its SSH account next.');}
  else if(route==='/api/identities')notify('SSH account created. Enable the host and account in the tables below.');
  else notify('Saved.');
  if(route.startsWith('/api/users')||route.startsWith('/api/groups'))await refreshIdentities();
  if(adminState.selectedUserId&&adminState.detailTab==='keys')await refreshKeys(adminState.selectedUserId);
  return value;
 }catch(e){notify(e.message,true);return null;}
}
function ownership(root,h){
 const panel=section(root,'Ownership','hostOwnership');
 panel.append(text('p','Owner: '+(h.owner_name??(h.owner_id?'Unavailable':'Unassigned'))));
 const choose=document.createElement('select');choose.setAttribute('aria-label','New host owner');
 const transfer=button('Transfer ownership',async()=>{
  const owner_id=Number(choose.value),name=choose.selectedOptions[0]?.text;
  if(!owner_id||!panel.isConnected)return;
  transfer.disabled=true;choose.disabled=true;
  try{
   if(!await UI.confirm('Transfer '+h.name+' to '+name+'?','This removes all shares and invalidates sessions, leases, approvals and pending execution. The new owner must share access again.'))return;
   if(!panel.isConnected)return;
   await api('/api/hosts/transfer',{host_id:h.id,expected_owner_id:h.owner_id,owner_id,confirm:true});
   await refresh();await refreshIdentities();
  }catch(e){notify(e.message,true);}
  finally{choose.disabled=false;transfer.disabled=!choose.value;}
 });
 transfer.disabled=true;choose.disabled=true;
 choose.add(new Option('Choose new owner',''));
 choose.onchange=()=>{transfer.disabled=!choose.value;};
 panel.append(choose,transfer);
 api('/api/users').then(users=>{
  if(!panel.isConnected)return;
  for(const u of users)if(u.kind==='human'&&u.enabled&&!u.must_change&&u.id!==h.owner_id)choose.add(new Option(u.username,String(u.id)));
  choose.disabled=choose.options.length===1;
  if(choose.disabled)panel.append(text('p','No other active human accounts.'));
 }).catch(e=>{if(panel.isConnected)notify(e.message,true);});
}
function render(state){
 adminState.latestState=state;refreshChoices();
 const pressure=$('storagePressure'),storage=state.storage;
 pressure.hidden=!storage;
 if(storage){const free=storage.free_bytes===null?'unknown':(storage.free_bytes/1048576).toFixed(0)+' MiB';pressure.textContent=(storage.admission_blocked?'Command admission paused: '+storage.reasons.join(', ').replaceAll('_',' ')+'. ':'Storage: ')+free+' free · '+(storage.payload_bytes===undefined?'unknown':(storage.payload_bytes/1048576).toFixed(1)+' MiB')+' retained command payload · '+(storage.audit_rows??'unknown')+' audit rows';pressure.classList.toggle('error',!!storage.admission_blocked);}
 const choices=$('consoleIdentity');const previous=choices.value;choices.replaceChildren();
 const enabledHosts=new Map(state.hosts.filter(h=>h.enabled).map(h=>[h.id,h]));
 for(const identity of state.identities.filter(i=>i.enabled&&enabledHosts.has(i.host_id))){
  const h=enabledHosts.get(identity.host_id),option=document.createElement('option');
  option.value=identity.id;option.textContent=h.name+' / '+identity.username;choices.append(option);
 }
 if([...choices.options].some(o=>o.value===previous))choices.value=previous;

 const root=$('tables');root.replaceChildren();adminState.loaded=true;updatePage();
 const folders=[...new Set(state.hosts.map(h=>h.folder).filter(Boolean))].sort(),filter=$('hostFolderFilter'),prior=filter.value;
 filter.replaceChildren(new Option('All groups',''),new Option('Ungrouped','__ungrouped__'),...folders.map(f=>new Option(f,f)));filter.value=[...filter.options].some(o=>o.value===prior)?prior:'';
 $('hostFolders').replaceChildren(...folders.map(f=>new Option(f,f)));
 if(adminState.adminView==='hosts'){
  if(adminState.selectedHostId){const h=state.hosts.find(h=>h.id===adminState.selectedHostId);if(h){ownership(root,h);section(root,'SSH accounts','hostAccounts',[button(h.enabled?'Disable host':'Enable host',()=>action('/api/toggle',{type:'host',id:h.id,enabled:!h.enabled}))]);createTable('hostAccounts',state.identities.filter(i=>i.host_id===h.id).map(i=>{const m=state.managed_ssh?.find(m=>m.identity_id===i.id);return {...i,account_state:m?.status==='draft'?'Setup required':m?.status==='revoked'?'Revoked':m?.rotating?'Rotating':i.enabled?'Enabled':'Disabled'};}),['username','account_state'],h.owner_id!=null&&h.owner_id===adminState.currentAdminUserId?(item,td)=>{
    const m=state.managed_ssh?.find(m=>m.identity_id===item.id);
    if(!m||m.status==='active')td.append(button(item.enabled?'Disable':'Enable',()=>action('/api/toggle',{type:'identity',id:item.id,enabled:!item.enabled})));
    if(!item.enabled){if(!m)td.append(button('Replace mounted key',async()=>{const key=await UI.input('Replace mounted SSH key','Enter the absolute private key path. Existing SSH grants and leases are removed.');if(key&&await UI.confirm('Replace credential?','Reassign access explicitly after replacement.'))await action('/api/identities/update',{id:item.id,key_path:key});}));if(!m||m.status==='revoked')td.append(button('Archive account',async()=>{if(await UI.confirm('Archive '+item.username+'?','Remove access permanently and retain job history. Remove remote key authorization separately.'))await action('/api/identities/archive',{id:item.id,confirm:true});}));}
    if(m){const add=(label,op)=>{const b=button(label,()=>managedAction(op,item.id,b));td.append(b);};if(m.status==='draft'||m.rotating)add('Resume setup','details');if(m.status==='active'&&!m.rotating)add('Rotate key','rotate');if(m.rotating)add('Cancel rotation','cancel-rotation');if(m.status!=='revoked')add('Revoke key','revoke');else add('Generate replacement','regenerate');}
   }:null,item=>identityLabel(item));}}
  else{const groups=new Map();for(const h of state.hosts){if(filter.value&&(filter.value==='__ungrouped__'?!!h.folder:h.folder!==filter.value))continue;const folder=h.folder||'Ungrouped';if(!groups.has(folder))groups.set(folder,[]);groups.get(folder).push(h);}
   if(!groups.size)root.append(text('p','No hosts. Add a host to get started.'));
   let n=0;for(const [folder,hosts] of [...groups].sort((a,b)=>a[0].localeCompare(b[0]))){const id='hostGroup'+n++;section(root,folder+' ('+hosts.length+')',id,folder!=='Ungrouped'&&state.hosts.filter(h=>h.folder===folder).every(h=>h.owner_id!=null&&h.owner_id===adminState.currentAdminUserId)?[button('Rename group',async()=>{const d=await UI.fields('Rename host group','Move every host in this group. Empty means Ungrouped.',[{name:'to',label:'Group name',value:folder,required:false}]);if(d)await action('/api/hosts/group-rename',{from:folder,to:d.to});})]:[]);createTable(id,hosts.map(h=>({...h,account_count:state.identities.filter(i=>i.host_id===h.id).length})),['name','address','port','account_count','enabled'],null,null,'name',h=>navigate('hosts/'+h.id));}
  }
 }else if(['jobs','audit'].includes(adminState.adminView)){
  if(adminState.adminView==='jobs'){
   const inbox=section(root,'Access requests','accessRequestTable');
   inbox.tabIndex=0;inbox.setAttribute('role','region');inbox.setAttribute('aria-label','Access requests');
   const note=text('p','Review requests here. Create any lease in the owning account’s Access tab.');
   note.className='description';inbox.before(note);
   const items=(state.access_requests||[]).map(r=>({...r,agent_id:agentLabel(state.agents.find(a=>a.id===r.agent_id)),identity_id:accountName(r.identity_id),requested:r.purpose+' · '+r.minutes+' min'}));
   createTable('accessRequestTable',items,['agent_id','identity_id','requested','expires','status'],(r,td)=>{
    if(r.status==='pending')for(const [label,decision] of [['Mark reviewed','reviewed'],['Dismiss','dismissed']])
     td.append(button(label,()=>action('/api/access-requests',{request_id:r.request_id,decision})));
   });
  }
  section(root,views[adminState.adminView].title,'activityTable');
  const items=state[adminState.adminView].map(j=>({...j,review_summary:j.review_reason?(j.classification+' · '+(j.risk_score??'—')+'/100 · '+j.review_reason.replaceAll('_',' ')):(j.status==='pending'?'Human review':'—'),oneShot:j.access_mode==='standing'||state.identities.find(i=>i.id===j.identity_id)?.username==='root'||state.grants.some(g=>g.agent_id===j.agent_id&&g.identity_id===j.identity_id&&g.approval_mode==='manual'),agent_id:agentLabel(state.agents.find(a=>a.id===j.agent_id)),identity_id:state.identities.find(i=>i.id===j.identity_id)?identityLabel(state.identities.find(i=>i.id===j.identity_id)):j.identity_id}));
  createTable('activityTable',items,schema[adminState.adminView],adminState.adminView==='jobs'?(j,td)=>{if(j.status==='pending'){td.append(button('Approve once',()=>action('/api/approvals',{job_id:j.id,approve:true})));if(!j.oneShot)td.append(button('Allow 15m',()=>action('/api/approvals',{job_id:j.id,approve:true,minutes:15})));td.append(button('Deny',()=>action('/api/approvals',{job_id:j.id,approve:false})));}if(['pending','queued','running'].includes(j.status))td.append(button('Cancel',()=>action('/api/jobs/cancel',{job_id:j.id})));}:null);
 }
 const pending=state.jobs.filter(j=>j.status==='pending').length+(state.access_requests||[]).filter(r=>r.status==='pending').length;$('pendingCount').hidden=!pending;$('pendingCount').textContent=pending;
 applyFilter();
}
async function refresh(){try{render(await api('/api/state'));renderAccess();}catch(e){notify(e.message,true);}}
$('refresh').addEventListener('click',async()=>{if(adminState.adminView==='reviewer')return Promise.all([loadReviewer(),loadDiscord()]);await refresh();await refreshIdentities();});

export {action,render,refresh};
