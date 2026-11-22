const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { JSDOM } = require('jsdom');
const source = name => fs.readFileSync(path.join(__dirname,'..',name),'utf8');
const ctx = vm.createContext({URL,TextEncoder});
for (const f of ['request-core.js','vision-core.js']) vm.runInContext(source(f),ctx);
const core = ctx.AIDLP_REQUEST_CORE, vision = ctx.AIDLP_VISION_CORE;
let count = 0;
function test(name,fn) { fn(); count++; console.log('PASS '+name); }
const body = text => JSON.stringify({action:'next',messages:[{author:{role:'user'},content:{content_type:'text',parts:[text]}}]});
test('known sends classified by exact origin',() => {
  assert.equal(core.route('/backend-api/conversation','https://chatgpt.com/','POST'),'chatgpt');
  assert.equal(core.route('https://evil.test/backend-api/conversation','https://chatgpt.com/','POST'),null);
  assert.equal(core.route('/backend-api/conversation','https://chatgpt.com/','GET'),null);
  assert.equal(core.route('/api/organizations/a/chat_conversations/b/completion','https://claude.ai/','POST'),'claude');
  assert.equal(core.route('/api/organizations/a/chat_conversations','https://claude.ai/','POST'),null);
});
test('all new text and metadata scanned',() => {
  assert.match(core.inspect('chatgpt',body('SECRET')),/SECRET/);
  assert.match(core.inspect('claude',JSON.stringify({prompt:'hi',metadata:{note:'SECRET'}})),/SECRET/);
});
test('unsupported schemas and attachment references blocked',() => {
  for (const raw of ['{}','null','[]','invalid',JSON.stringify({prompt:'ok',attachments:[{id:'already-uploaded'}]})]) assert.throws(() => core.inspect('claude',raw));
  assert.throws(() => core.inspect('chatgpt',JSON.stringify({action:'new-protocol',messages:[]})));
  assert.throws(() => core.inspect('unsupported-upload',body('hello')));
  assert.throws(() => core.inspect('chatgpt','a'.repeat(core.MAX_BYTES+1)));
});
test('regenerate without new messages still requires a known action',() => {
  assert.equal(typeof core.inspect('chatgpt','{"action":"variant","messages":[],"parent_message_id":"123"}'),'string');
  assert.throws(() => core.inspect('chatgpt','{"action":"next","messages":[]}'));
});
test('strict complete scan verdict and policy actions',() => {
  const good = {danger:false,matches:[],llm:{status:'ok'}};
  assert.equal(core.cleanVerdict(good),true);
  for (const status of ['timeout','down','disabled','skipped']) assert.equal(core.cleanVerdict({...good,llm:{status}}),false);
  assert.equal(core.cleanVerdict({...good,llm:{status:'disabled'}},false),true);
  assert.equal(core.cleanVerdict({...good,danger:true,matches:[{action:'redact'}]}),false);
  assert.equal(core.cleanVerdict({...good,danger:true,matches:[{action:'warn'}]}),true);
  assert.equal(core.cleanVerdict({...good,danger:true}),false);
});
test('vision refuses remote endpoints and redirect credentials',() => {
  assert.equal(vision.endpoint(),'http://127.0.0.1:11434');
  assert.equal(vision.endpoint('http://[::1]:11434'),'http://[::1]:11434');
  for (const url of ['http://100.64.0.2:11434','http://100.64.0.1:11434','https://cloud.test','http://localhost:11434','http://127.0.0.1.evil.test','http://user@127.0.0.1','http://127.0.0.1/api']) assert.throws(() => vision.endpoint(url));
});
test('vision rejects malformed or off-screen boxes',() => {
  for (const box of [null,{}, {x:0,y:0,width:0,height:0},{x:.9,y:0,width:.2,height:.2},{x:NaN,y:0,width:1,height:1}]) assert.throws(() => vision.rect(box));
  assert.equal(vision.overlap({x:0,y:0,width:1,height:1},{x:0,y:0,width:1,height:1}),1);
});
async function main() {
  let handler, scanned;
  const worker = vm.createContext({URL,TextEncoder,Map,Set,chrome:{runtime:{onMessage:{addListener:f => handler=f}}},
    AIDLP_REQUEST_CORE:core,
    AIDLP_POLICY:{load:async()=>{},enginePolicies:()=>[{status:'active',action:'replace',detectors:['PersonName']}]},
    fetchPolicies:async()=>({ok:true,policies:[]}),
    AIDLP_NATIVE:{scanText:async args => {scanned=args; return {danger:false,matches:[],llm:{status:'ok'}};}}
  });
  vm.runInContext(source('request-worker.js'),worker);
  const send = (patch={},sender={tab:{id:1},frameId:0,url:'https://chatgpt.com/'}) => new Promise(resolve => handler({type:'AI_DLP_REQUEST_CHECK',url:'https://chatgpt.com/backend-api/conversation',method:'POST',body:body('hello'),...patch},sender,resolve));
  assert.equal((await send({policies:[]})).allow,true);
  assert.equal(scanned.policies[0].detectors[0],'PersonName');
  assert.equal((await send({},{})).allow,false);
  worker.AIDLP_NATIVE.scanText = async()=>({danger:false,matches:[],llm:{status:'disabled'}});
  assert.equal((await send()).allow,false);
  worker.fetchPolicies = async()=>({ok:false});
  assert.equal((await send()).allow,false);
  count++; console.log('PASS worker ignores caller policy, authenticates origin, blocks incomplete scans and policy outage');
  let captureCount=0, visionFetches=0, visionHandler;
  let configuration={enabled:true,endpoint:'http://127.0.0.1:11434',model:'test'};
  let capabilities=[], rectangle={x:0,y:0,width:0,height:0};
  const visionContext=vm.createContext({URL,TextEncoder,TextDecoder,Uint8Array,AbortController,Map,Set,Date,JSON,Math,setTimeout,clearTimeout,
    AIDLP_VISION_CORE:vision,btoa:s=>Buffer.from(s,'binary').toString('base64'),
    OffscreenCanvas:class {getContext(){return {fillRect(){},fillText(){},strokeRect(){}};} async convertToBlob(){return new Blob(['synthetic']);}},
    fetch:async(url)=>{visionFetches++;return new Response(JSON.stringify(url.endsWith('/api/show')?{capabilities}:{response:JSON.stringify(rectangle)}));},
    chrome:{storage:{local:{get:async()=>({aidlp_visual:configuration})}},runtime:{onMessage:{addListener:f=>visionHandler=f},getURL:()=> 'chrome-extension://test/'},tabs:{query:async()=>[{id:1,url:'https://chatgpt.com/'}],captureVisibleTab:async()=>{captureCount++;throw Error('Must not capture');}}}
  });
  vm.runInContext(source('vision-worker.js'),visionContext);
  const locate=()=>new Promise(resolve=>visionHandler({type:'AI_DLP_VISION_LOCATE'},{tab:{id:1,windowId:1},frameId:0,url:'https://chatgpt.com/'},resolve));
  assert.equal((await locate()).ok,false); assert.equal(captureCount,0);
  capabilities=['vision'];assert.equal((await locate()).ok,false);assert.equal(captureCount,0);
  configuration.endpoint='http://100.64.0.2:11434';const fetched=visionFetches;
  assert.equal((await locate()).ok,false);assert.equal(visionFetches,fetched);
  count++;console.log('PASS vision worker never captures before capability/calibration checks and refuses Tailscale');
  const dom = new JSDOM('<textarea id="editor"></textarea><input id="password" type="password"><textarea id="search" aria-label="Search"></textarea>',{url:'https://example.test/chat',runScripts:'outside-only',pretendToBeVisual:true});
  const w = dom.window;
  w.innerWidth=1000; w.innerHeight=800;
  w.Element.prototype.getBoundingClientRect = function() {return {left:100,top:400,width:600,height:160,right:700,bottom:560};};
  let enabled=true, calls=0, mutate=false;
  w.chrome={storage:{local:{get:async key => key === 'aidlp_visual' ? {aidlp_visual:{enabled}} : {},set:async()=>{}}},runtime:{sendMessage:async()=>{calls++; if(mutate) w.document.body.append(w.document.createElement('div')); return {ok:true,box:{x:.1,y:.5,width:.6,height:.2}};}}};
  for(const f of ['discovery.js','vision-core.js','visual-discovery.js']) w.eval(source(f));
  const discovery=w.AIDLP_DISCOVERY.create({doc:w.document,win:w});
  const visual=()=>w.AIDLP_VISUAL.create({doc:w.document,win:w,discovery});
  w.document.elementFromPoint=()=>w.document.getElementById('editor');
  let v=visual();
  assert.equal(v.resolve({x:.1,y:.5,width:.6,height:.2}).id,'editor');
  w.document.elementFromPoint=()=>w.document.getElementById('password');
  assert.equal(v.resolve({x:.1,y:.5,width:.6,height:.2}),null);
  w.document.elementFromPoint=()=>w.document.getElementById('search');
  assert.equal(v.resolve({x:.1,y:.5,width:.6,height:.2}),null);
  w.document.elementFromPoint=()=>w.document.getElementById('editor');
  assert.equal((await v.locate()).id,'editor');
  await v.locate(); assert.equal(calls,1);
  mutate=true; v=visual(); assert.equal(await v.locate(),null);
  enabled=false; const before=calls; assert.equal(await visual().locate(),null); assert.equal(calls,before);
  assert.equal(v.restore(['textarea']),null); // ambiguous selector cannot restore
  count++; console.log('PASS visual DOM mapping, hard exclusions, one-shot cache, mutation invalidation, opt-in');
  dom.window.close();
  console.log(`${count} guard test groups passed`);
}
main().catch(e=>{console.error(e);process.exitCode=1;});
