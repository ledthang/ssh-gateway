import {$,node} from '../shared/dom.mjs';
import {UI} from '../shared/dialog.mjs';
import {state,notice,api} from './state.mjs';

async function refreshMyKeys(){
 try{
  const keys=await api('/api/keys');const root=$('myKeys');root.replaceChildren();
  const table=node('table'),head=node('tr');
  for(const label of ['Label','Scopes','Expiration','Status',''])head.append(node('th',label));
  table.append(head);
  for(const key of keys){
   const tr=node('tr');
   tr.append(node('td',key.name),node('td',key.scopes.join(', ')),node('td',new Date(key.expires).toLocaleString()),
    node('td',key.revoked?'Revoked':'Active'));
   const actions=node('td');
   if(!key.revoked){
    const btn=node('button','Revoke');btn.addEventListener('click',async()=>{
     if(!await UI.confirm('Revoke API key?','Applications using this key will lose access.'))return;
     try{await api('/api/keys/revoke',{id:key.id});await refreshMyKeys();}catch(e){notice(e.message,true);}
    });actions.append(btn);
   }
   tr.append(actions);table.append(tr);
  }
  root.append(table);
 }catch(e){notice('API keys: '+e.message);}
}
$('accountReload').addEventListener('click',()=>void refreshMyKeys());
for(const [button,id,form,error] of [['keyEditorButton','keyEditor','selfKeyForm','keyEditorError'],['passwordEditorButton','passwordEditor','selfPasswordForm','passwordEditorError']]){$(button).onclick=()=>{$(form).reset();if(form==='selfKeyForm')UI.scopes($(form),UI.scopeList(state.role));$(error).textContent='';$(id).showModal();};}
for(const b of document.querySelectorAll('[data-close-editor]'))b.onclick=()=>$(b.dataset.closeEditor).close();
$('selfKeyForm').addEventListener('submit',async e=>{
 e.preventDefault();
 const form=e.target,submit=form.querySelector('button[type=submit]');if(submit.disabled)return;
 const data=Object.fromEntries(new FormData(form));
 data.scopes=[...form.querySelectorAll('[name=scope]:checked')].map(x=>x.value);delete data.scope;if(!data.scopes.length)return $('keyEditorError').textContent='Choose at least one permission.';
 data.expires_days=Number(data.expires_days);submit.disabled=true;$('keyEditorError').textContent='';
 try{
  const created=await api('/api/keys/create',data);
  $('keyEditor').close();await UI.secret(created.token,'API key created');notice('API key created.');
  await refreshMyKeys();
 }catch(err){$('keyEditorError').textContent=err.message;}finally{submit.disabled=false;}
});
$('selfPasswordForm').addEventListener('submit',async e=>{
 e.preventDefault();
 const data=Object.fromEntries(new FormData(e.target));
 if(data.new_password!==data.confirm_password)return $('passwordEditorError').textContent='Passwords do not match.';delete data.confirm_password;
 try{await api('/api/auth/password',data);e.target.reset();$('passwordEditor').close();notice('Password changed. Other Web sessions have been signed out.');}
 catch(err){$('passwordEditorError').textContent=err.message;}
});

export {refreshMyKeys};
