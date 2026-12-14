import {stateLabel,$,text} from '../shared/dom.mjs';
import {adminState,rowDialog} from './state.mjs';
import {applyFilter} from './navigation.mjs';
import {accountType} from './choices.mjs';
import {action} from './resources.mjs';

function indexRow(tr){tr.dataset.search=Array.from(tr.querySelectorAll('td:not(:last-child)')).map(td=>td.textContent).join(' ').toLowerCase();}
function addActions(td,label){
 const controls=[...td.children];if(controls.length<=1)return;
 const trigger=button('Manage',()=>{
  $('rowTitle').textContent=label;$('rowBody').replaceChildren();
  // Rebuild controls as proxies so closing the dialog never removes table controls.
  for(const control of controls){
   if(control.tagName==='BUTTON')$('rowBody').append(button(control.textContent,()=>{rowDialog.close();control.click();}));
   else if(control.tagName==='SELECT'){
    const field=document.createElement('label');field.className='field';field.textContent=control.getAttribute('aria-label')||'Role';
    const select=control.cloneNode(true);select.value=control.value;select.addEventListener('change',()=>{rowDialog.close();control.value=select.value;control.dispatchEvent(new Event('change'));});field.append(select);$('rowBody').append(field);
   }else $('rowBody').append(control.cloneNode(true));
  }
  rowDialog.showModal();
 });
 trigger.setAttribute('aria-label','Manage '+label);td.replaceChildren(trigger);
}
const columnLabels={permissions:'Permissions',review_summary:'Approval / risk',access_mode:'Access mode',access_state:'Effective access',account_state:'Status',group:'Group',account_count:'Accounts',key_status:'Status',account:'SSH account',subject:'User or group',id:'ID',name:'Name',address:'Address',port:'Port',enabled:'Status',host_id:'Host',username:'Username',agent_id:'API key',identity_id:'SSH account',requested:'Requested access',expires:'Expires',revoked:'Revoked',command:'Command',status:'Status',ts:'Time',actor:'Actor',action:'Action',target:'Target',kind:'Type',role:'Role',must_change:'Password change',description:'Description',members:'Members',subject_type:'Type',subject_id:'User or group',scopes:'Scopes',groups:'Groups',source:'Source',user_id:'Owner'};
const schema={
 hosts:['name','address','port','enabled'],
 identities:['host_id','username','enabled'],
 agents:['name','enabled'],
 grants:['agent_id','identity_id','mode'],
 leases:['agent_id','identity_id','expires'],
 jobs:['agent_id','identity_id','command','review_summary','status'],
 audit:['ts','actor','action','target']
};
function button(label,onClick){
 const b=text('button',label);b.type='button';b.addEventListener('click',onClick);return b;
}
function createTable(target,items,columns,actions,actionLabel=null,linkColumn=null,open=null){
 const root=$(target);root.replaceChildren();
 const table=document.createElement('table'),head=document.createElement('tr');
 for(const col of columns)head.append(text('th',columnLabels[col]||col));if(actions)head.append(text('th','Actions'));table.append(head);
 for(const item of items){
  const tr=document.createElement('tr');
  for(const col of columns){let v=item[col];if(col==='enabled')v=v?'Enabled':'Disabled';if(col==='kind')v=accountType(v,item.role);if(col==='must_change'||col==='revoked')v=v?'Yes':'No';if(col==='expires'||col==='ts')v=new Date(v).toLocaleString();const cell=text('td',Array.isArray(v)?v.join(', '):v);cell.dataset.label=columnLabels[col]||col;if(['enabled','account_state','key_status','status'].includes(col))cell.replaceChildren(stateLabel(v,'span'));if(col==='source'&&!item.direct){cell.dataset.label='Group';cell.replaceChildren(text('span',v));cell.className='group-source';}if(col===linkColumn&&open){const link=button(String(v),()=>open(item));link.className='resource-link';cell.replaceChildren(link);}tr.append(cell);}
  if(actions){const td=document.createElement('td');td.className='row-controls';actions(item,td);tr.append(td);if(target==='keyPermissions'||target==='activityTable'||target==='accessRequestTable')td.classList.add('inline-row-actions');else addActions(td,actionLabel?actionLabel(item):item.username||item.name||item.account||'permission');}indexRow(tr);if(!actions)tr.dataset.search=tr.textContent.toLowerCase();if(open){tr.classList.add('resource-row');tr.addEventListener('click',e=>{if(!e.target.closest('button,select,a,input'))open(item);});}table.append(tr);
 }
 if(!items.length){const tr=document.createElement('tr'),td=text('td','No entries');td.colSpan=columns.length+(actions?1:0);td.className='empty-row';tr.append(td);table.append(tr);}root.append(table);applyFilter();
}
function section(parent,title,id,actions=[]){
 const wrapper=document.createElement('section');wrapper.dataset.adminPane=adminState.adminView;const bar=document.createElement('div');bar.className='section-heading';bar.append(text('h3',title),...actions);const target=document.createElement('div');target.id=id;target.className='table-scroll';if(!['userList','groupsList','activityTable','keysList'].includes(id))wrapper.append(bar);wrapper.append(target);parent.append(wrapper);return target;
}

export {schema,button,createTable,section};
