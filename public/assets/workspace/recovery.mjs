import {$,node} from '../shared/dom.mjs';
import {state,api,hostFor} from './state.mjs';

const dialog=$('hostRecovery');
const links=$('hostRecoveryLinks'),status=$('hostRecoveryStatus'),notes=$('hostRecoveryNotes');
const labels=new Map([['kvm','Open KVM'],['hypervisor','Open Hypervisor Console']]);
let current=null;

function canRead(hostId){
 const host=hostFor(hostId);
 return !!host&&(host.can_manage||host.enabled&&!host.suspended&&state.identities.some(account=>account.host_id===hostId&&account.enabled&&account.capabilities.includes('ssh:connect')));
}

async function recoveryDetails(hostId){
 if(!canRead(hostId))return null;
 const result=await api('/api/hosts/recovery?host_id='+hostId);
 return canRead(hostId)?result:null;
}

function reset(){
 links.replaceChildren();notes.textContent='';notes.hidden=true;status.textContent='';
}

function externalOrigin(value){
 try{
  const url=new URL(value);
  if(url.protocol!=='https:'||url.username||url.password||url.pathname!=='/'||url.search||url.hash||
     url.hostname.replace(/\.$/,'')===location.hostname.replace(/\.$/,''))return null;
  return url.href;
 }catch{return null;}
}

async function openRecovery(hostId){
 if(dialog.open||!canRead(hostId))return;
 const attempt={hostId};current=attempt;reset();
 $('hostRecoveryName').textContent=hostFor(hostId).name;
 status.textContent='Loading recovery options…';dialog.showModal();
 try{
  const result=await recoveryDetails(hostId);
  if(!dialog.open||current!==attempt)return;
  if(!result){status.textContent='Recovery unavailable.';return;}
  if(!result.configured){status.textContent='No recovery options configured or shared with you.';return;}
  for(const {kind,url} of result.links){
   const href=externalOrigin(url),label=labels.get(kind);
   if(!href||!label)continue;
   const link=node('a',label);
   link.href='/api/hosts/recovery/console?host_id='+hostId+'&kind='+encodeURIComponent(kind);link.target='_blank';link.rel='noopener noreferrer';link.referrerPolicy='no-referrer';
   link.addEventListener('click',event=>{if(current!==attempt||!canRead(hostId))event.preventDefault();});
   const row=node('li');row.append(link);links.append(row);
  }
  notes.textContent=result.notes;
  notes.hidden=!result.notes;
  status.textContent=links.childElementCount?'Sign in separately. Availability is not checked.':result.notes?'Console links are unavailable.':'Recovery unavailable.';
 }catch{if(dialog.open&&current===attempt)status.textContent='Recovery unavailable.';}
}

function updateRecovery(){
 if(dialog.open&&current&&!canRead(current.hostId)){reset();dialog.close();}
}

dialog.addEventListener('close',()=>{if(!dialog.open){current=null;reset();}});
export {openRecovery,recoveryDetails,updateRecovery};
