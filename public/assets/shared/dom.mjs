export const $=id=>document.getElementById(id);
export function node(tag,content){const n=document.createElement(tag);if(content!==undefined)n.textContent=String(content);return n;}
export function text(tag,value){const e=document.createElement(tag);e.textContent=String(value??'');return e;}
