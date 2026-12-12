import {$} from '../shared/dom.mjs';
import {UI} from '../shared/dialog.mjs';
import {api} from './state.mjs';

let reviewerState=null,reviewerBusy=false;
function updateReviewerForm(){
 const enabled=!!reviewerState&&!reviewerBusy,custom=$('reviewerMode').value==='custom',replacement=$('reviewerKeyAction').value==='replace';
 $('reviewerMode').disabled=!enabled;
 $('reviewerFields').hidden=!custom;$('reviewerFields').disabled=!enabled||!custom;
 $('reviewerKeyField').hidden=!replacement;$('reviewerKey').disabled=!replacement||!reviewerState?.can_store_secret;
 $('reviewerKey').required=replacement&&!!reviewerState?.can_store_secret;
 $('reviewerKeyAction').options[1].disabled=!reviewerState?.can_store_secret;
 $('reviewerEndpoint').required=custom;$('reviewerModel').required=custom;$('reviewerTimeout').required=custom;
 $('reviewerForm').querySelector('[type=submit]').disabled=!enabled;
 $('reviewerTest').disabled=!enabled||!reviewerState.enabled;
 $('reviewerRemoveKey').hidden=custom||!reviewerState?.has_secret;
 $('reviewerRemoveKey').disabled=!enabled;
}
function showReviewer(state){
 reviewerState=state;
 $('reviewerPolicyVersion').textContent='Policy '+state.policy_revision+' · maximum auto-approval risk '+state.max_auto_risk+'/100 (fixed security limit)';
 $('reviewerMode').value=state.mode;
 $('reviewerEndpoint').value=state.endpoint||'';
 $('reviewerDestination').value=state.destination_ip||'';
 $('reviewerMigration').hidden=!state.migration_pending;
 $('reviewerModel').value=state.model||'';
 $('reviewerTimeout').value=state.timeout_ms;
 $('reviewerKeyAction').value='keep';$('reviewerKey').value='';
 $('reviewerKeyHint').textContent=state.can_store_secret?(state.secret_unavailable?'Saved key cannot be decrypted. Remove or replace it.':state.has_secret?'A key is configured and will not be displayed.':'No key is configured.'):
  'Settings encryption key is unavailable. Check the data volume or restore the key.';
 updateReviewerForm();
}
async function reviewerTask(fn,message){
 if(reviewerBusy)return;
 reviewerBusy=true;updateReviewerForm();const status=$('reviewerStatus');
 status.classList.remove('error');status.textContent=message;
 try{status.textContent=await fn();}catch(error){status.classList.add('error');status.textContent=error.message;}
 finally{reviewerBusy=false;updateReviewerForm();}
}
function loadReviewer(){
 return reviewerTask(async()=>{showReviewer(await api('/api/settings/reviewer'));
  return reviewerState.enabled?'Reviewer ready.':'Reviewer inactive. Requests that need review remain pending.';},'Loading reviewer settings…');
}
$('reviewerMode').addEventListener('change',()=>updateReviewerForm());
$('reviewerKeyAction').addEventListener('change',()=>{$('reviewerKey').value='';updateReviewerForm();});
$('reviewerForm').addEventListener('submit',e=>{
 e.preventDefault();
 const mode=$('reviewerMode').value,data={mode,revision:reviewerState.revision};
 if(mode==='custom'){
  data.endpoint=$('reviewerEndpoint').value;data.model=$('reviewerModel').value;data.destination_ip=$('reviewerDestination').value.trim()||null;
  data.timeout_ms=Number($('reviewerTimeout').value);
  if($('reviewerKeyAction').value==='replace')data.secret=$('reviewerKey').value;
  if($('reviewerKeyAction').value==='remove')data.secret=null;
 }
 $('reviewerKey').value='';
 void reviewerTask(async()=>{showReviewer(await api('/api/settings/reviewer',data));return 'Settings saved.';},'Saving reviewer settings…');
});
$('reviewerRemoveKey').addEventListener('click',async()=>{
 if(reviewerBusy||!reviewerState?.has_secret||$('reviewerMode').value!=='disabled')return;
 if(!await UI.confirm('Remove saved provider key?','This deletes the saved encrypted credential and disables automated approval.'))return;
 void reviewerTask(async()=>{showReviewer(await api('/api/settings/reviewer',{mode:'disabled',secret:null,revision:reviewerState.revision}));return 'Saved key removed.';},'Removing saved key…');
});
$('reviewerTest').addEventListener('click',()=>void reviewerTask(async()=>{
 const result=await api('/api/settings/reviewer/test',{revision:reviewerState.revision});
 if(!result.ok)throw new Error(result.error);
 return 'Saved connection and model test passed.';
},'Testing the saved connection…'));
updateReviewerForm();

export {loadReviewer};
