'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {parse,summarize,collect,COMMAND}=require('../terminal-telemetry');
const sample=(cpu,rx,tx,at)=>parse('os\tLinux\ncpu\t'+cpu+'\nmem\t8192\t2048\nnet\teth0\t'+rx+'\t'+tx+'\nup\t700.5\nusers\t2\ndisk\t31\t/\n',at);
test('telemetry reports actual counters, CPU and network rates only after two samples',()=>{
 const a=sample('10\t0\t10\t80\t0\t0\t0\t0',1000,2000,1000);
 const b=sample('20\t0\t20\t160\t0\t0\t0\t0',9000,6000,9000);
 assert.equal(summarize(a).cpu,null);assert.equal(summarize(a).rx,null);
 const r=summarize(b,a);assert.equal(r.cpu,20);assert.equal(r.rx,1000);assert.equal(r.tx,500);
 assert.deepEqual(r.memory,{total:8388608,used:6291456});assert.equal(r.uptime,700.5);assert.equal(r.users,2);assert.deepEqual(r.disks,[{mount:'/',percent:31}]);
});
test('unsupported platform, reset counters and malformed data do not fabricate readings',()=>{
 const a=sample('10\t0\t10\t80\t0\t0\t0\t0',1000,2000,1000);
 const b=sample('1\t0\t1\t8\t0\t0\t0\t0',1,1,9000);
 assert.equal(summarize(b,a).cpu,null);assert.equal(summarize(b,a).rx,null);
 const c=parse('os\tFreeBSD\nnet\t__proto__\t1\t2\nmem\t100\t101\nup\tinvalid\ndisk\tno\t/\n',9000);
 assert.equal(c.mem,null);assert.equal(c.uptime,null);assert.equal(c.disks.length,0);assert.deepEqual(Object.keys(c.net),[]);assert.equal(summarize(c,a).os,'FreeBSD');
});
test('collector never opens an exec channel for a dead session',async()=>{
 await assert.rejects(collect({exec(){assert.fail('must not execute');}},()=>false),/Session closed/);
});
test('collector is a fixed bounded read-only command',()=>{assert.match(COMMAND,/\/proc\/stat/);assert.match(COMMAND,/df -lPk/);assert.doesNotMatch(COMMAND,/\bsudo\b/);});
