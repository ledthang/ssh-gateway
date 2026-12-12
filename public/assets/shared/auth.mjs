'use strict';
export const GatewayAuth=(()=>{
 let csrf='',current=null,resolveReady,navigating=false;
 const ready=new Promise(resolve=>{resolveReady=resolve;});
 const $=id=>document.getElementById(id);
 const loginPage=location.pathname==='/login';
 const destination=new URLSearchParams(location.search).get('next')==='/admin'?'/admin':'/';
 function go(path){if(!navigating){navigating=true;location.replace(path);}}
 function signIn(){document.documentElement.classList.remove('gateway-authenticated');go('/login?next='+encodeURIComponent(location.pathname==='/admin'?'/admin':'/'));}
 async function json(url,options={}){
  let response;
  try{response=await fetch(url,{credentials:'same-origin',cache:'no-store',...options});}
  catch{throw Error('Cannot reach SSH Gateway. Check your connection and retry.');}
  const value=await response.json().catch(()=>({}));
  if(!response.ok)throw Object.assign(Error(value.error||'HTTP '+response.status),{status:response.status});
  return value;
 }
 async function session(){const result=await json('/api/auth/session');csrf=result.csrf;current=result.user;return current;}
 async function request(url,payload){
  try{return await json(url,{method:payload===undefined?'GET':'POST',headers:payload===undefined?{}:{'content-type':'application/json','x-csrf-token':csrf},body:payload===undefined?undefined:JSON.stringify(payload)});}
  catch(e){if(e.status===401&&!loginPage)signIn();throw e;}
 }
 async function logout(){
  try{await request('/api/auth/logout',{});csrf='';current=null;signIn();}
  catch(e){if(e.status===401)signIn();else alert(e.message);}
 }
 async function initWorkspace(){
  try{const user=await session();if(user.must_change)return signIn();document.documentElement.classList.add('gateway-authenticated');resolveReady(user);window.dispatchEvent(new CustomEvent('gateway-authenticated',{detail:user}));}
  catch(e){if(e.status===401||e.status===403)return signIn();const status=$('sessionLoading');if(status)status.textContent=e.message+' Refresh to retry.';}
 }
 async function initLogin(){
  const login=$('loginForm'),change=$('passwordForm'),error=$('authError'),loading=$('authLoading');
  const showError=msg=>{error.hidden=!msg;error.textContent=msg||'';};
  function mode(changing,temporary=''){
   login.hidden=changing;change.hidden=!changing;loading.hidden=true;
   $('loginTitle').textContent=changing?'Choose a new password':'Sign in';
   $('loginSubtitle').textContent=changing?'Complete your first-time account setup.':'Connect to your remote systems.';
   if(changing){$('currentPassword').value=temporary;$('newPassword').focus();}else $('username').focus();
  }
  async function busy(form,fn){
   const submit=form.querySelector('button[type=submit]');if(submit.disabled)return;
   submit.disabled=true;showError('');
   try{await fn();}catch(e){showError(e.message);}finally{submit.disabled=false;}
  }
  login.addEventListener('submit',e=>{e.preventDefault();void busy(login,async()=>{
   const temporary=$('loginPassword').value;
   const result=await json('/api/auth/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({username:$('username').value,password:temporary})});
   csrf=result.csrf;
   let user;try{user=await session();}catch(e){if(e.status===401)throw Error('Session cookie was not retained. Check HTTPS and WEB_SECURE_COOKIE.');throw e;}
   $('loginPassword').value='';if(user.must_change)mode(true,temporary);else go(destination);
  });});
  change.addEventListener('submit',e=>{e.preventDefault();void busy(change,async()=>{
   const password=$('newPassword').value;
   if(password!==$('confirmPassword').value)throw Error('New passwords do not match.');
   if(password.length<12)throw Error('Use at least 12 characters.');
   if(password===$('currentPassword').value)throw Error('Choose a different password.');
   try{await request('/api/auth/password',{current_password:$('currentPassword').value,new_password:password});}
   catch(e){try{if(!(await session()).must_change){go(destination);return;}}catch{}throw e;}
   change.reset();go(destination);
  });});
  $('cancelPassword').addEventListener('click',async()=>{try{await request('/api/auth/logout',{});csrf='';current=null;change.reset();mode(false);}catch(e){if(e.status===401){mode(false);return;}showError(e.message);}});
  try{const user=await session();if(user.must_change)mode(true);else go(destination);}
  catch(e){mode(false);if(e.status!==401)showError(e.message);}
 }
 function init(){if(loginPage)void initLogin();else void initWorkspace();}
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init,{once:true});else init();
 return {request,ready,logout,user:()=>current,show:signIn};
})();
