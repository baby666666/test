'use strict';
const assert = require('node:assert/strict');
const {webcrypto} = require('node:crypto');
const ui = require('../../router/overlay/usr/ikuai/www/nativelink-build.js');
let count = 0;
function test(name, fn) { fn(); count++; process.stdout.write('ok '+name+'\n'); }
test('builder endpoint is an HTTPS origin', () => {
  assert.equal(ui.origin('https://build.example:9444/'), 'https://build.example:9444');
  for (const value of ['http://build.example', 'https://user:password@build.example', 'https://build.example/jobs', 'https://build.example/?q=a', 'https://build.example/#a', 'https://build.example\n.evil.invalid']) assert.throws(() => ui.origin(value));
});
test('download tickets cannot change the configured authority or path', () => {
  const ticket = {url:'https://build.example:9444/downloads/'+'a'.repeat(43), expires_at:4102444800};
  assert.equal(ui.ticketURL(ticket,'https://build.example:9444'),ticket.url);
  for (const value of [
    ticket.url.replace('https:', 'http:'), ticket.url.replace('build.example', 'evil.invalid'),
    ticket.url.replace(':9444', ':9445'), ticket.url+'?token=private', ticket.url+'#secret',
    'https://build.example:9444@evil.invalid/downloads/'+'a'.repeat(43),
    'https://build.example:9444/downloads/../../admin', 'javascript:alert(1)'
  ]) assert.throws(() => ui.ticketURL({...ticket,url:value},'https://build.example:9444'));
});
test('requests use unique UUID v4 and reject command-like labels', () => {
  const a=ui.createRequest('V1_1-NativeLink-test',webcrypto),b=ui.createRequest('V1_1-NativeLink-test',webcrypto);
  assert.notEqual(a.request_id,b.request_id);
  assert.match(a.request_id,/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/);
  assert.equal(a.kind,'router');
  for(const label of ['', 'x;echo y', 'x/y', 'a'.repeat(49), 'version.1', '-prefix'])assert.throws(()=>ui.createRequest(label,webcrypto));
});
test('unknown build states and malformed artifacts never become successful jobs', () => {
  const job={id:'9313706e-d154-408b-8cdd-a9d5ad032ad7',request_id:'481682be-dcbe-498e-a0d0-56fce541cd15',kind:'router',label:'V1_1-NativeLink-test',state:'succeeded',stage:'complete',artifacts:[{name:'firmware.bin',size_bytes:128,sha256:'a'.repeat(64)}]};
  assert.equal(ui.validateJob(job),job);
  for(const change of [{state:'success'}, {id:job.id.replace('-408b-','-108b-')}, {kind:'shell'}, {label:'a'.repeat(49)}, {artifacts:[{...job.artifacts[0],name:'../server.key'}]}, {artifacts:[{...job.artifacts[0],size_bytes:-1}]}, {artifacts:[{...job.artifacts[0],sha256:'bad'}]}])assert.throws(()=>ui.validateJob({...job,...change}));
});
test('mobile targets require explicit safe activation and remain isolated', () => {
  for(const kind of ['android','ios']) {
    const generic=ui.createRequest('NativeLink-test',webcrypto,kind);
    assert.equal(generic.kind,kind);assert.equal(generic.activation,'generic');assert.equal('mode' in generic,false);
    const bound=ui.createRequest('NativeLink-test',webcrypto,kind,'router','lend');
    assert.equal(bound.mode,'lend');assert.equal('bootstrap' in bound,false);
    const job={...bound,id:bound.request_id,state:'queued',stage:'queued',artifacts:[],activation_expires_at:4102444800};
    assert.equal(ui.validateJob(job,kind),job);
    assert.throws(()=>ui.validateJob(job,kind==='android'?'ios':'android'));
    assert.throws(()=>ui.validateJob({...job,activation_expires_at:undefined},kind));
    assert.throws(()=>ui.createRequest('NativeLink-test',webcrypto,kind,'router','shell'));
    assert.throws(()=>ui.createRequest('NativeLink-test',webcrypto,kind,'generic','both'));
  }
  assert.throws(()=>ui.createRequest('test',webcrypto,'shell'));
});
test('first setup accepts canonical IPv4 and rejects shell/path text',()=>{
  assert.equal(ui.endpointIPv4('192.0.2.1'),'192.0.2.1');
  for(const value of ['192.000.2.1','256.1.1.1','1.2.3','1.2.3.4;id','1.2.3.4/24','router.example','1.2.3.4\n'])assert.throws(()=>ui.endpointIPv4(value));
});
process.stdout.write(JSON.stringify({passed:true,scope:'build UI boundary helpers',count})+'\n');
