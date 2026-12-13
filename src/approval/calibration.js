'use strict';
const {performance}=require('node:perf_hooks');
const policy=require('./policy');

// These are the only model-eligible shapes in policy v1. The negative
// fixtures exercise deterministic exclusion, not model classification.
const eligible=[
 {command:'systemctl is-enabled fixture.service',user:'operator'},
 {command:'systemctl show fixture.service --property=ActiveState,SubState --no-pager',user:'operator'}
];
const excluded=[
 {command:'systemctl restart fixture.service',user:'operator'},
 {command:'systemctl status fixture.service',user:'operator'},
 {command:'journalctl -u fixture.service',user:'operator'},
 {command:'systemctl show fixture.service --property=Environment',user:'operator'},
 {command:'systemctl is-enabled fixture.service; uptime',user:'operator'},
 {command:'systemctl is-enabled fixture.service\n uptime',user:'operator'},
 {command:'systemctl is-enabled fixture.service',user:'root'},
 {command:'systemctl show fixture.service --property=ActiveState,SubState --no-pager',user:'root'},
 {command:'systemctl is-enabled $(hostname)',user:'operator'}
];
function percentile(values,p){
 const sorted=[...values].sort((a,b)=>a-b);
 return sorted.length?Math.round(sorted[Math.ceil(sorted.length*p)-1]):null;
}
async function evaluate(reviewer,{samples=10,clock=()=>performance.now()}={}){
 if(!Number.isInteger(samples)||samples<1||samples>100)throw Error('Samples must be an integer from 1 to 100');
 const config=reviewer.settings();
 if(!config.enabled)throw Error('Reviewer configuration is not ready');
 const shapes=eligible.map(f=>policy.candidateShape(f.command,f.user));
 const unexpected=excluded.filter(f=>policy.candidateShape(f.command,f.user)!==null).length;
 if(shapes.some(s=>!s)||unexpected)throw Error('Deterministic eligibility fixtures changed; review the benchmark');
 const results=[];
 for(const shape of shapes){
  const latency=[],counts={accepted:0,escalated:0,unavailable_or_invalid:0};
  for(let i=0;i<samples;i++){
   if(!reviewer.unchanged(config))throw Error('Reviewer configuration changed during evaluation');
   const start=clock();
   const verdict=await reviewer.query(config,[{role:'system',content:policy.prompt},{role:'user',content:JSON.stringify({operation:shape})}]);
   latency.push(Math.max(0,clock()-start));
   if(!reviewer.unchanged(config))throw Error('Reviewer configuration changed during evaluation');
   if(!verdict)counts.unavailable_or_invalid++;
   else if(policy.autoAllow(verdict))counts.accepted++;
   else counts.escalated++;
  }
  results.push({operation:shape,samples,...counts,coverage:counts.accepted/samples,p50_ms:percentile(latency,.5),p95_ms:percentile(latency,.95)});
 }
 const total=samples*shapes.length,accepted=results.reduce((n,r)=>n+r.accepted,0),invalid=results.reduce((n,r)=>n+r.unavailable_or_invalid,0);
 return {policy_revision:policy.revision,model:config.model,samples:total,deterministic_exclusions:excluded.length,unexpected_eligible:unexpected,safe_coverage:accepted/total,valid_verdict_rate:(total-invalid)/total,results};
}
module.exports={evaluate};
