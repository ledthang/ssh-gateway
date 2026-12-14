function remoteJoin(dir,name){
 if(name==='..'){if(dir==='/'||dir==='.')return dir==='/'?'/':'..';if(/^(?:\.\.\/)*\.\.$/.test(dir))return dir+'/..';return dir.replace(/\/?[^/]+\/?$/,'')||(dir.startsWith('/')?'/':'.');}
 if(dir==='.'||dir==='')return name;
 return (dir.endsWith('/')?dir:dir+'/')+name;
}
function sameContext(a,b){return !!(a&&b&&a.session===b.session&&a.dir===b.dir&&a.generation===b.generation);}
const validName=name=>typeof name==='string'&&!!name&&name!=='.'&&name!=='..'&&!/[\/\0\r\n]/.test(name);
function fileSize(n){if(n<1024)return n+' B';if(n<1024*1024)return (n/1024).toFixed(1)+' KiB';return (n/(1024*1024)).toFixed(1)+' MiB';}
const MAX_SELECTION=20,MAX_TRANSFER_BYTES=8*1024*1024;
function visibleEntries(entries,filter,sort,showHidden=false){
 const query=filter.toLowerCase();
 const compare=(a,b)=>{
  const byName=()=>a.name.localeCompare(b.name);
  switch(sort){
   case 'size':return b.size-a.size||byName();
   case 'size-asc':return a.size-b.size||byName();
   case 'modified':return b.mtime-a.mtime||byName();
   case 'name-desc':return b.name.localeCompare(a.name);
   default:return byName();
  }
 };
 return entries.filter(f=>(showHidden||!f.name.startsWith('.'))&&f.name.toLowerCase().includes(query)).sort((a,b)=>Number(b.is_dir)-Number(a.is_dir)||compare(a,b));
}
export {remoteJoin,sameContext,validName,fileSize,visibleEntries,MAX_SELECTION,MAX_TRANSFER_BYTES};
