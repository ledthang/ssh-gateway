import {$,node} from '../shared/dom.mjs';
import {state,notice,api,identity,hostFor} from './state.mjs';
import {showView,closeFiles,updateSelection} from './shell.mjs';
import {selectIdentity} from './explorer.mjs';
import {renderMetrics,requestMetrics} from './telemetry.mjs';
import {openRecovery,recoveryDetails} from './recovery.mjs';
import {connectionFailure,nativeSshCommand} from './terminal-diagnostics.mjs';

const diagnostics=$('connectionDiagnostics');
let detailsTab=null,detailsGeneration=0;
function detailsContext(){
 const tab=state.tabs.get(state.current);
 if(state.view!=='terminal'||!tab?.failure)return null;
 const account=state.identities.find(({id})=>id===tab.identity);
 if(!account?.enabled||!account.capabilities.includes('ssh:connect')||account.host_id!==tab.hostId)return null;
 const host=hostFor(account.host_id);
 if(!host?.enabled||host.suspended)return null;
 const command=nativeSshCommand(account,host);
 return {tab,command:tab.failure.stage!=='host_trust'&&command===tab.attemptCommand?command:null};
}
function clearDetails(){
 detailsGeneration++;
 $('connectionRecovery').hidden=true;
 $('connectionTarget').textContent='';
 $('connectionFailure').value='';
 $('nativeSshCommand').value='';
 $('connectionCopyStatus').textContent='';
 $('nativeSshDetails').hidden=true;
}
function updateConnectionDetails(){
 const context=detailsContext();
 $('connectionDetails').hidden=!context;
 if(!diagnostics.open)return;
 if(!context||context.tab!==detailsTab){clearDetails();diagnostics.close();return;}
 const {tab,command}=context;
 $('connectionTarget').textContent=tab.label;
 $('connectionFailure').value=tab.failure.label+': '+tab.failure.message;
 $('nativeSshDetails').hidden=!command;
 $('nativeSshCommand').value=command||'';
}
diagnostics.addEventListener('close',()=>{if(!diagnostics.open){detailsTab=null;clearDetails();}});
$('connectionDetails').onclick=async()=>{
 const context=detailsContext();if(!context||diagnostics.open)return;
 detailsTab=context.tab;clearDetails();diagnostics.showModal();updateConnectionDetails();
 const generation=detailsGeneration;
 try{
  const recovery=await recoveryDetails(context.tab.hostId);
  if(diagnostics.open&&detailsGeneration===generation&&detailsContext()?.tab===context.tab)$('connectionRecovery').hidden=!recovery?.configured;
 }catch{/* Diagnostics remain usable if the optional recovery settings cannot be read. */}
};
$('connectionRecovery').onclick=()=>{
 const context=detailsContext();
 if(!diagnostics.open||!context||context.tab!==detailsTab)return;
 diagnostics.close();
 void openRecovery(context.tab.hostId);
};
async function copyDetails(field,command=false){
 const context=detailsContext();
 if(!diagnostics.open||!context||context.tab!==detailsTab||command&&!context.command){updateConnectionDetails();return;}
 const input=$(field),value=command?context.command:context.tab.failure.label+': '+context.tab.failure.message;
 try{
  await navigator.clipboard.writeText(value);
  if(diagnostics.open&&detailsTab===context.tab)$('connectionCopyStatus').textContent='Copied.';
 }catch{
  if(diagnostics.open&&detailsTab===context.tab){input.focus();input.select();$('connectionCopyStatus').textContent='Copy the selected text manually.';}
 }
}
$('copyConnectionFailure').onclick=()=>void copyDetails('connectionFailure');
$('copyNativeSsh').onclick=()=>void copyDetails('nativeSshCommand',true);

function failTab(tab,stage,fromGateway=false){
 if(!tab.failure||fromGateway&&!tab.failureFromGateway){
  tab.failure=connectionFailure(stage);tab.failureFromGateway=fromGateway;
  tab.terminal.writeln('\r\n\x1b[31m'+tab.failure.message+'\x1b[0m');
 }
 tab.status='Failed';renderTabs();
}

function makeTabLabel(id,label){
 const wrapper=node('div');wrapper.className='tab'+(state.current===id?' active':'');
 const tab=state.tabs.get(id),button=node('button');button.className='quiet tab-label';const dot=node('span');dot.className='session-dot '+tab.status.toLowerCase();dot.setAttribute('aria-hidden','true');const title=node('span',label);title.className='tab-title';const status=node('span',tab.status);status.className='tab-status';button.append(dot,title,status);button.setAttribute('aria-pressed',String(state.current===id));button.title=label+' ('+tab.status+')';button.addEventListener('click',()=>activate(id));
 const close=node('button','×');close.className='close-tab';close.title='Close SSH session';close.setAttribute('aria-label','Close '+label);
 close.addEventListener('click',()=>closeTab(id));wrapper.append(button,close);return wrapper;
}
function renderTabs(){
 $('tabs').replaceChildren();for(const [id,tab] of state.tabs)$('tabs').append(makeTabLabel(id,tab.label));
 $('emptyTerminal').hidden=state.tabs.size>0;$('sessionCount').textContent=state.tabs.size+' session'+(state.tabs.size===1?'':'s');const active=state.tabs.get(state.current);$('activeSessionInfo').textContent=active?active.label+' · '+active.status:'Disconnected';updateSelection();for(const row of $('hostList').querySelectorAll('.host-row')){row.querySelector('.identity-dot').classList.toggle('enabled',[...state.tabs.values()].some(t=>t.identity===Number(row.dataset.identity)&&t.status==='Connected'));}
}
function activate(id){
 if(!state.tabs.has(id))return;
 if(state.current!==id)closeFiles();state.current=id;selectIdentity(state.tabs.get(id).identity);
 for(const [key,tab] of state.tabs){tab.container.classList.toggle('active',key===id);tab.container.style.display=key===id?'block':'none';}
 renderTabs();requestMetrics();
 const tab=state.tabs.get(id);if(state.view==='terminal'){tab.fit.fit();tab.terminal.focus();resizeTab(tab);}
}
function resizeTab(tab){if(state.view==='terminal'&&tab.ws.readyState===WebSocket.OPEN)tab.ws.send(JSON.stringify({type:'resize',cols:tab.terminal.cols,rows:tab.terminal.rows}));}
async function createTab(){
 let id=null;
 try{
  const user=identity(),host=hostFor(user.host_id);
  if(!host?.enabled||state.role==='viewer')throw Error('SSH account unavailable');
  if(state.tabs.size>=8)throw Error('Maximum eight terminal tabs');
  showView('terminal');
  id=String(Date.now())+'-'+String(Math.random());
  const area=node('div');area.className='terminal-instance';$('terminalArea').append(area);
  const terminal=new Terminal({cursorBlink:true,convertEol:false,scrollback:2000,
   theme:{background:'#101212',foreground:'#e4e7e5'},fontSize:13});
  const fit=new FitAddon.FitAddon();terminal.loadAddon(fit);terminal.open(area);
  const tab={identity:user.id,hostId:host.id,attemptCommand:nativeSshCommand(user,host),label:host.name+' / '+user.username,status:'Connecting',container:area,terminal,fit,ws:{readyState:0,close:()=>{}}};
  state.tabs.set(id,tab);activate(id);terminal.writeln('\x1b[36mConnecting to '+host.name+'...\x1b[0m');
  const ticket=await api('/api/terminal/ticket',{identity_id:user.id,cols:terminal.cols,rows:terminal.rows});
  if(!state.tabs.has(id))return;
  const protocol=location.protocol==='https:'?'wss:':'ws:';
  const ws=new WebSocket(protocol+'//'+location.host+'/ws/terminal',['ssh-gateway','sgt.'+ticket.ticket]);
  tab.ws=ws;
  let socketOpened=false;
  ws.onopen=()=>{socketOpened=true;resizeTab(tab);};
  ws.onmessage=event=>{
   if(!state.tabs.has(id))return;
   try{const data=JSON.parse(event.data);
    if(data.type==='data')terminal.write(data.data);
    if(data.type==='ready'){tab.sessionId=data.session_id;tab.status='Connected';renderTabs();requestMetrics();terminal.writeln('\r\n\x1b[32mConnected.\x1b[0m');}
    if(data.type==='telemetry'){tab.telemetry=data.metrics||null;tab.telemetryReceived=Date.now();tab.telemetryUnavailable=!!data.unavailable;if(state.current===id)renderMetrics();}
    if(data.type==='error')failTab(tab,data.stage==='browser'?'unknown':data.stage,true);
   }catch{terminal.writeln('\r\nInvalid terminal event');}
  };
  ws.onclose=()=>{if(!state.tabs.has(id))return;if(tab.status==='Connecting')failTab(tab,socketOpened?'unknown':'browser');else if(tab.status!=='Failed')tab.status='Disconnected';renderTabs();terminal.writeln('\r\n\x1b[33m[SSH disconnected]\x1b[0m');};
  ws.onerror=()=>{if(!state.tabs.has(id))return;failTab(tab,socketOpened?'unknown':'browser');};
  terminal.onData(data=>{if(ws.readyState===WebSocket.OPEN)ws.send(JSON.stringify({type:'input',data}));});
  terminal.onResize(()=>resizeTab(tab));
 }catch(error){if(id&&state.tabs.has(id))failTab(state.tabs.get(id),'gateway');else if(!id)notice(error.message,true);}
}
function closeTab(id){
 const tab=state.tabs.get(id);if(!tab)return;
 const wasActive=state.current===id;state.tabs.delete(id);
 try{tab.ws.close();}catch{}
 tab.terminal.dispose();tab.container.remove();
 if(wasActive){state.current=null;state.selected=null;closeFiles();selectIdentity(null);if(state.tabs.size)activate(state.tabs.keys().next().value);else renderTabs();}else renderTabs();
}

const terminalResize=new ResizeObserver(()=>{if(state.view!=='terminal')return;const tab=state.tabs.get(state.current);if(tab){tab.fit.fit();resizeTab(tab);}});terminalResize.observe($('terminalArea'));

export {activate,createTab,closeTab,renderTabs,updateConnectionDetails};
