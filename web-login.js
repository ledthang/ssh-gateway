'use strict';
/* Shared Web login for SSH Gateway. Session cookies are HttpOnly and never kept in JS. */
const GatewayAuth=(()=>{
 let csrf='',current=null,readyResolve;
 const ready=new Promise(resolve=>{readyResolve=resolve;});
 const make=(tag,content)=>{const el=document.createElement(tag);if(content!==undefined)el.textContent=content;return el;};
 const overlay=make('div');overlay.id='gateway-login';
 overlay.style.cssText='position:fixed;inset:0;display:flex;align-items:center;justify-content:center;background:#080f1d;z-index:10000;font:15px system-ui;color:#e2e8f0';
 const panel=make('div');panel.style.cssText='width:min(430px,95vw);background:#131e2f;border:1px solid #3b4f6f;border-radius:12px;padding:24px;box-shadow:0 20px 70px #0008;';
 const title=make('h2','SSH Gateway · Login');
 const details=make('p','Sign in with your Web user account.');
 const form=make('form');
 const user=make('input'),password=make('input'),currentPassword=make('input'),newPassword=make('input');
 user.placeholder='Username';user.autocomplete='username';user.required=true;user.value='admin';
 password.type='password';password.placeholder='Password';password.autocomplete='current-password';password.required=true;
 currentPassword.type='password';currentPassword.placeholder='Current password';currentPassword.autocomplete='current-password';
 newPassword.type='password';newPassword.placeholder='New password (12+ characters)';newPassword.autocomplete='new-password';
 const button=make('button','Sign in');button.type='submit';
 const error=make('div');error.style.cssText='color:#fca5a5;margin-top:12px;white-space:pre-wrap';
 for(const el of [user,password,currentPassword,newPassword])el.style.cssText='display:block;width:100%;padding:11px;margin:10px 0;background:#1e293b;border:1px solid #64748b;border-radius:7px;color:white;box-sizing:border-box';
 form.append(user,password,currentPassword,newPassword,button,error);panel.append(title,details,form);overlay.append(panel);
 // Hidden required controls prevent HTML form submission, even when not visible.
 // Switch both visibility and validation as one atomic mode transition.
 function mode(change){
  changing=change;
  user.style.display=change?'none':'block';
  password.style.display=change?'none':'block';
  user.required=!change;
  password.required=!change;
  currentPassword.style.display=change?'block':'none';
  newPassword.style.display=change?'block':'none';
  currentPassword.required=change;
  newPassword.required=change;
  if(change){
   newPassword.minLength=12;
   currentPassword.focus();
  }else user.focus();
  title.textContent=change?'Change initial password':'SSH Gateway · Login';
  button.textContent=change?'Change password':'Sign in';
 }
 let changing=false;
 mode(false);
 async function json(url,options={}){
  const response=await fetch(url,{credentials:'same-origin',...options});
  const value=await response.json();
  if(!response.ok)throw Error(value.error||'HTTP '+response.status);
  return value;
 }
 function authenticated(u){
  current=u;overlay.style.display='none';document.documentElement.classList.add('gateway-authenticated');readyResolve(u);
  window.dispatchEvent(new CustomEvent('gateway-authenticated',{detail:u}));
 }
 function show(){document.documentElement.classList.remove('gateway-authenticated');overlay.style.display='flex';}
 async function establish(){
  try{
   const session=await json('/api/auth/session');
   csrf=session.csrf;
   if(session.user.must_change){mode(true);details.textContent='Enter your current password and choose a new one (12+ characters).';show();return;}
   authenticated(session.user);
  }catch{show();}
 }
 form.addEventListener('submit',async e=>{
  e.preventDefault();error.textContent='';button.disabled=true;
  try{
   if(changing){
    await request('/api/auth/password',{current_password:currentPassword.value,new_password:newPassword.value});
    currentPassword.value='';newPassword.value='';
    mode(false);
    const session=await json('/api/auth/session');csrf=session.csrf;authenticated(session.user);
   }else{
    const result=await json('/api/auth/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({username:user.value,password:password.value})});
    password.value='';csrf=result.csrf;
    if(result.user.must_change){
     mode(true);details.textContent='Re-enter the temporary password and set a new one (12+ characters).';
    }else authenticated(result.user);
   }
  }catch(err){error.textContent=err.message;}finally{button.disabled=false;}
 });
 async function request(url,payload){
  const result=await json(url,{method:payload===undefined?'GET':'POST',
    headers:payload===undefined?{}:{'content-type':'application/json','x-csrf-token':csrf},
    body:payload===undefined?undefined:JSON.stringify(payload)});
  return result;
 }
 async function logout(){
  try{await request('/api/auth/logout',{});}catch{}
  csrf='';current=null;show();location.reload();
 }
 function init(){
  document.body.append(overlay);
  show();
  establish();
 }
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init,{once:true});else init();
 return {request,ready,logout,user:()=>current,show};
})();
