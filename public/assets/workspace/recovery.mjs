import {$,node} from '../shared/dom.mjs';
import {state,api,hostFor,notice} from './state.mjs';
import {openWorkspaceSerial} from './terminal.mjs';
import {refreshSerialPort} from './serial.mjs';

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

function samePort(a,b){return !!a&&!!b&&a.id===b.id&&a.label===b.label;}
function addSerial(attempt,port){
 const button=node('button','Open Serial');
 button.type='button';
 const row=node('li');row.append(button);links.append(row);
 const live=()=>dialog.open&&current===attempt&&canRead(attempt.hostId);
 button.onclick=async()=>{
  if(!live()||button.disabled)return;
  button.disabled=true;
  try{
   // The card and grant can change while the dialog remains open.
   const fresh=await recoveryDetails(attempt.hostId);
   if(!live())return;
   if(!samePort(fresh?.serial,port)){
    row.remove();status.textContent='Serial access is no longer available here.';return;
   }
   const visible=await refreshSerialPort();
   if(!live())return;
   if(!samePort(visible,port)){
    status.textContent='Serial access could not be verified. Try again.';return;
   }
   // Refresh may have removed the grant. A stale click must not open a
   // different enrollment, request a ticket, or connect automatically.
   dialog.close();
   openWorkspaceSerial(port);
   if(state.current!=='serial')notice('Serial tab could not be opened.',true);
  }catch{if(live())status.textContent='Serial access could not be verified. Try again.';}
  finally{button.disabled=false;}
 };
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
  if(result.serial)addSerial(attempt,result.serial);
  notes.textContent=result.notes;
  notes.hidden=!result.notes;
  status.textContent=links.querySelector('a')?'External consoles require separate sign-in. Availability is not checked.':
   result.serial?'Connect from the Serial tab. Availability is not checked.':result.notes?'Console links are unavailable.':'Recovery unavailable.';
 }catch{if(dialog.open&&current===attempt)status.textContent='Recovery unavailable.';}
}

function updateRecovery(){
 if(dialog.open&&current&&!canRead(current.hostId)){reset();dialog.close();}
}

dialog.addEventListener('close',()=>{if(!dialog.open){current=null;reset();}});
export {openRecovery,recoveryDetails,updateRecovery};
