import {$,node} from '../shared/dom.mjs';
import {UI} from '../shared/dialog.mjs';
import {api,notice} from './state.mjs';

const dialog=$('hostSettings'),form=$('hostShareForm');
const labels=[['ssh:connect','Terminal',1],['sftp:read','Read files',2],['sftp:write','Write files',4],['mcp:call','MCP',8]];
let context=null;
const account=$('shareAccount'),recipient=$('shareRecipient');
function selected(){const [subject_type,subject_id]=recipient.value.split(':');return {identity_id:Number(account.value),subject_type,subject_id:Number(subject_id)};}
function error(message){$('hostSettingsStatus').textContent=message||'';}
function options(select,items){select.replaceChildren(...items.map(([value,name])=>new Option(name,String(value))));}
function sync(){
 if(!context)return;
 const key=selected(),grant=context.data.grants.find(g=>g.identity_id===key.identity_id&&g.subject_type===key.subject_type&&g.subject_id===key.subject_id);
 for(const [permission,,bit] of labels)form.querySelector('input[value="'+permission+'"]').checked=!!(grant?.capabilities&bit);
}
function render(data){
 $('hostSettingsTitle').textContent=data.host.name+' — Host Settings';
 $('hostSettingsOwner').textContent='Owner: '+data.host.owner_name;
 $('hostSettingsAddress').textContent=data.host.address+':'+data.host.port+(data.host.suspended?' · Suspended':data.host.enabled?'':' · Draft / disabled');
 options(account,data.identities.map(i=>[i.id,i.username]));
 options(recipient,[...data.users.map(u=>['user:'+u.id,u.username+(u.kind==='service'?' (service account)':'')]),...data.groups.map(g=>['group:'+g.id,g.name+' (group)'])]);
 form.hidden=!data.identities.length||!recipient.options.length;
 const root=$('hostShareRows');root.replaceChildren();
 if(!data.identities.length)root.append(node('p','No SSH accounts yet.'));
 else if(!data.grants.length)root.append(node('p','No shares. Ownership does not grant connection access.'));
 for(const g of data.grants){
  const row=node('div');row.className='host-share-row';
  const name=node('strong',data.identities.find(i=>i.id===g.identity_id)?.username||'SSH account');
  const person=(g.subject_type==='user'?data.users:data.groups).find(u=>u.id===g.subject_id);
  const description=node('span',(person?.username||person?.name||'Unavailable '+g.subject_type)+' · '+labels.filter(([, ,bit])=>g.capabilities&bit).map(([,label])=>label).join(', '));description.className='muted';
  const info=node('div');info.className='grow';info.append(name,description);
  const edit=node('button','Edit');edit.type='button';edit.disabled=!person;edit.dataset.unavailable=String(!person);edit.setAttribute('aria-label','Edit share for '+(person?.username||person?.name||'unavailable recipient'));
  edit.onclick=()=>{account.value=String(g.identity_id);recipient.value=g.subject_type+':'+g.subject_id;sync();account.focus();};
  const revoke=node('button','Revoke');revoke.type='button';revoke.setAttribute('aria-label','Revoke share for '+(person?.username||person?.name||'unavailable recipient'));
  revoke.onclick=async()=>{const current=context;if(!current||current.busy)return;if(!await UI.confirm('Revoke this share?','Access depending on this share is revoked immediately.'))return;if(context!==current)return;await mutate(current,{identity_id:g.identity_id,subject_type:g.subject_type,subject_id:g.subject_id,enabled:false});};
  row.append(info,edit,revoke);root.append(row);
 }
 sync();
}
function busy(value){for(const element of dialog.querySelectorAll('form input,form select,form button,#hostShareRows button'))element.disabled=value||element.dataset.unavailable==='true'; if(context)context.busy=value;}
async function fetchSettings(current){
 const data=await api('/api/hosts/settings?host_id='+current.host);
 if(context!==current||!dialog.open)return false;
 current.data=data;render(data);busy(current.busy);return true;
}
async function mutate(current,payload){
 if(context!==current||current.busy)return;
 busy(true);error('');
 try{await api('/api/hosts/share',payload);if(context===current&&dialog.open){await fetchSettings(current);error('Sharing updated.');}await current.refresh();}
 catch(e){if(context===current&&dialog.open)error(e.message);else notice(e.message,true);}
 finally{if(context===current&&dialog.open)busy(false);}
}
export async function openHostSettings(host,refresh){
 if(dialog.open)return;
 const current={host,refresh,data:null,busy:false};context=current;
 $('hostSettingsTitle').textContent='Host Settings';$('hostSettingsOwner').textContent='';$('hostSettingsAddress').textContent='';$('hostShareRows').replaceChildren();form.hidden=true;error('Loading…');dialog.showModal();
 try{if(await fetchSettings(current))error('');}
 catch(e){if(context===current&&dialog.open)error(e.message);}
}
account.onchange=sync;recipient.onchange=sync;
form.onsubmit=async event=>{
 event.preventDefault();const current=context;if(!current?.data||current.busy)return;
 const capabilities=[...form.querySelectorAll('input[type=checkbox]:checked')].map(x=>x.value);
 if(!capabilities.length)return error('Select at least one capability, or revoke the share.');
 await mutate(current,{...selected(),enabled:true,capabilities});
};
$('closeHostSettings').onclick=()=>dialog.close();
dialog.addEventListener('close',()=>{context=null;form.hidden=true;$('hostShareRows').replaceChildren();});
