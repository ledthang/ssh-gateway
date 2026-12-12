'use strict';
const {err}=require('../core/validation');
async function readWithLimit(req,limit){let raw='';for await(const chunk of req){raw+=chunk;if(Buffer.byteLength(raw)>limit)err('Payload too large',413);}try{return raw?JSON.parse(raw):{}}catch{err('Invalid JSON',400);}}
function send(res,status,obj){res.writeHead(status,{'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff'});res.end(JSON.stringify(obj));}

module.exports={readWithLimit,send};
