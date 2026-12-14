export const $=id=>document.getElementById(id);
export function node(tag,content){const n=document.createElement(tag);if(content!==undefined)n.textContent=String(content);return n;}
export function text(tag,value){const e=document.createElement(tag);e.textContent=String(value??'');return e;}

const tones=new Map([
 ...['Active','Enabled','Configured','Connected','Succeeded','Completed'].map(v=>[v,'good']),
 ...['Expired','Rotating','Setup required','Change required','Pending','Queued','Running'].map(v=>[v,'warning']),
 ...['Disabled','Revoked','Suspended','Failed','Denied'].map(v=>[v,'danger'])
]);
export function stateLabel(value,tag='strong'){
 const label=text(tag,value);
 const tone=tones.get(value)||tones.get(String(value).replace(/^./,c=>c.toUpperCase()));
 if(tone)label.className='state-label state-'+tone;
 return label;
}
