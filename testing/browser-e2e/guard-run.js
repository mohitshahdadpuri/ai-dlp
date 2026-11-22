/* Installed-extension transport regression. All vendor DNS is mapped to a local
 * HTTPS receiver. Native scanning is a deterministic worker fixture; no live
 * account, native-host registry entry, Tailscale LLM or chat data is used. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const https = require('node:https');
const http = require('node:http');
const {spawnSync} = require('node:child_process');
const puppeteer = require('puppeteer-core');
const {WebSocketServer} = require('ws');
const paceIndex=process.argv.indexOf('--pace');
const pace=Math.max(0,Number(paceIndex<0?0:process.argv[paceIndex+1]))*1000;
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const extension=path.resolve(__dirname,'../../ai-dlp-capture',process.argv.includes('--dist')?'dist':'.');
function certs(){
  const dir=path.join(__dirname,'certs');fs.mkdirSync(dir,{recursive:true});
  const key=path.join(dir,'guard-key.pem'),cert=path.join(dir,'guard-cert.pem');
  if(!fs.existsSync(key)||!fs.existsSync(cert)){
    const args=['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','30','-subj','/CN=chatgpt.com'];
    if(!['openssl','C:\\Program Files\\Git\\usr\\bin\\openssl.exe'].some(bin=>spawnSync(bin,args,{stdio:'ignore'}).status===0))throw Error('OpenSSL required');
  }
  return {key:fs.readFileSync(key),cert:fs.readFileSync(cert)};
}
(async()=>{
  const received=[];
  const server=https.createServer(certs(),(req,res)=>{
    if(req.method==='GET'){res.setHeader('Content-Type','text/html');res.end('<!doctype html><title>AI DLP request regression</title><h1 id="case">Request backstop</h1><p>Local receiving server; deterministic scanner fixture</p>' + (req.url === '/vision' ? '<textarea id="unlabeled-editor" style="position:fixed;box-sizing:border-box;left:100px;top:400px;width:600px;height:160px"></textarea>' : ''));return;}
    let body='';req.on('data',b=>body+=b);req.on('end',()=>{received.push({url:req.url,body});res.setHeader('Content-Type','application/json');res.end('{}');});
  });
  const sockets=new WebSocketServer({server});sockets.on('connection',ws=>ws.on('message',b=>received.push({url:'websocket',body:b.toString()})));
  await new Promise(r=>server.listen(0,'127.0.0.1',r));const port=server.address().port;
  const visionImages=[];
  const ollama=http.createServer((req,res)=>{
    let raw='';req.on('data',b=>raw+=b);req.on('end',()=>{
      const data=JSON.parse(raw);
      res.setHeader('Content-Type','application/json');
      if(req.url==='/api/show'){res.end(JSON.stringify({capabilities:['vision']}));return;}
      visionImages.push(data.images);
      const box=visionImages.length===1?{x:.15,y:160/300,width:.7,height:.3}:{x:.1,y:.5,width:.6,height:.2};
      res.end(JSON.stringify({response:JSON.stringify(box)}));
    });
  });
  await new Promise(r=>ollama.listen(0,'127.0.0.1',r));
  let browser;
  try{
    browser=await puppeteer.launch({executablePath:'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',headless:false,pipe:true,enableExtensions:true,args:['--host-resolver-rules=MAP chatgpt.com 127.0.0.1,MAP claude.ai 127.0.0.1','--ignore-certificate-errors','--no-proxy-server','--window-size=1200,850']});
    const id=await browser.installExtension(extension);
    const target=await browser.waitForTarget(t=>t.type()==='service_worker'&&t.url().startsWith(`chrome-extension://${id}/`));
    const worker=await target.worker();
    await worker.evaluate(async()=>{
      await chrome.storage.local.set({aidlp_request_guard:{enabled:true},aidlp_visual:{enabled:false},aidlp_policy:{enabled:false},aidlp_api_base:'http://127.0.0.1:1'});
      globalThis.guardFixtureStatus='ok';globalThis.guardFixtureDelay=120;
      fetchPolicies=async()=>({ok:true,policies:[]});
      AIDLP_NATIVE.scanText=async({text})=>{
        await new Promise(r=>setTimeout(r,globalThis.guardFixtureDelay));
        const danger=text.includes('SECRET');
        return {danger,matches:danger?[{action:'block',pattern:'TEST',value:'SECRET'}]:[],llm:{status:globalThis.guardFixtureStatus}};
      };
    });
    for(let i=0;i<40;i++){if(await worker.evaluate(async()=>(await chrome.scripting.getRegisteredContentScripts()).filter(x=>x.id.startsWith('aidlp-request')).length===2))break;await sleep(100);}
    const page=await browser.newPage();await page.goto(`https://chatgpt.com:${port}/`);
    await page.waitForFunction(()=>window.__aidlpRequestInstalled===true);
    await page.evaluate(()=>{
      window.payload=text=>JSON.stringify({action:'next',messages:[{author:{role:'user'},content:{content_type:'text',parts:[text]}}]});
      window.send=text=>fetch('/backend-api/conversation',{method:'POST',headers:{'Content-Type':'application/json'},body:payload(text)}).then(()=>true,()=>false);
    });
    let count=0;
    async function test(name,fn){
      const start=Date.now();await page.evaluate(n=>{document.getElementById('case').textContent=n;},name);
      await fn();count++;console.log('PASS '+name);await sleep(Math.max(0,pace-(Date.now()-start)));
    }
    await test('clean fetch reaches receiving server once',async()=>{const n=received.length;assert.equal(await page.evaluate(()=>send('hello')),true);assert.equal(received.length,n+1);assert.match(received.at(-1).body,/hello/);});
    await test('sensitive edit never reaches receiving server',async()=>{const n=received.length;assert.equal(await page.evaluate(()=>send('SECRET changed edit')),false);assert.equal(received.length,n);});
    await test('fetch body is immutable while awaiting scan',async()=>{const n=received.length;assert.equal(await page.evaluate(async()=>{const init={method:'POST',headers:{'Content-Type':'application/json'},body:payload('snapshot')};const p=fetch('/backend-api/conversation',init);init.body=payload('SECRET');return !!(await p);}),true);assert.equal(received.length,n+1);assert.match(received.at(-1).body,/snapshot/);assert.doesNotMatch(received.at(-1).body,/SECRET/);});
    await test('abort during scan sends no bytes',async()=>{const n=received.length;assert.equal(await page.evaluate(async()=>{const controller=new AbortController();const p=fetch('/backend-api/conversation',{method:'POST',headers:{'Content-Type':'application/json'},body:payload('cancel'),signal:controller.signal}).then(()=>true,()=>false);setTimeout(()=>controller.abort(),20);return p;}),false);assert.equal(received.length,n);});
    await test('unknown schema and attachment references fail closed',async()=>{const n=received.length;await page.evaluate(async()=>{for(const body of ['{}',JSON.stringify({action:'next',messages:[],attachments:['uploaded-id']})]){try{await fetch('/backend-api/conversation',{method:'POST',headers:{'Content-Type':'application/json'},body});throw Error('Unexpected send');}catch(e){if(e.message==='Unexpected send')throw e;}}});assert.equal(received.length,n);});
    await test('XHR clean sends once; sensitive emits error',async()=>{const n=received.length;const outcomes=await page.evaluate(async()=>{const sendXHR=text=>new Promise(resolve=>{const xhr=new XMLHttpRequest();xhr.open('POST','/backend-api/conversation');xhr.setRequestHeader('Content-Type','application/json');xhr.onload=()=>resolve('load');xhr.onerror=()=>resolve('error');xhr.send(payload(text));});return [await sendXHR('xhr clean'),await sendXHR('SECRET')];});assert.deepEqual(outcomes,['load','error']);assert.equal(received.length,n+1);});
    await test('XHR abort suppresses queued send',async()=>{const n=received.length;await page.evaluate(async()=>{const xhr=new XMLHttpRequest();xhr.open('POST','/backend-api/conversation');xhr.send(payload('abort'));xhr.abort();await new Promise(r=>setTimeout(r,300));});assert.equal(received.length,n);});
    await test('sync XHR and beacon cannot bypass async gate',async()=>{const n=received.length;assert.deepEqual(await page.evaluate(()=>{let blocked=false;try{const x=new XMLHttpRequest();x.open('POST','/backend-api/conversation',false);x.send(payload('SECRET'));}catch(_){blocked=true;}return [blocked,navigator.sendBeacon('/backend-api/conversation',payload('SECRET'))];}),[true,false]);assert.equal(received.length,n);});
    await test('unknown WebSocket protocol sends no frame',async()=>{const n=received.length;assert.equal(await page.evaluate(async port=>{const ws=new WebSocket(`wss://chatgpt.com:${port}/backend-api/conversation`);await new Promise((r,j)=>{ws.onopen=r;ws.onerror=j;});let blocked=false;try{ws.send('SECRET');}catch(_){blocked=true;}ws.close();return blocked;},port),true);assert.equal(received.length,n);});
    await test('incomplete LLM verdict fails closed',async()=>{const n=received.length;await worker.evaluate(()=>{globalThis.guardFixtureStatus='timeout';});assert.equal(await page.evaluate(()=>send('otherwise clean')),false);assert.equal(received.length,n);await worker.evaluate(()=>{globalThis.guardFixtureStatus='ok';});});
    await test('unrelated endpoint retains native fetch behavior',async()=>{const n=received.length;await page.evaluate(()=>fetch('/telemetry',{method:'POST',body:'unrelated'}));assert.equal(received.length,n+1);});
    await test('Claude prompt and transcript strings are scanned',async()=>{await page.goto(`https://claude.ai:${port}/`);await page.waitForFunction(()=>window.__aidlpRequestInstalled);const n=received.length;const results=await page.evaluate(async()=>{const send=prompt=>fetch('/api/organizations/test/chat_conversations/test/completion',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({prompt})}).then(()=>true,()=>false);return [await send('voice transcript clean'),await send('SECRET transcript')];});assert.deepEqual(results,[true,false]);assert.equal(received.length,n+1);});
    await test('visual fallback calibrates locally, maps editor and caches selector',async()=>{
      await worker.evaluate(async endpoint=>{
        await chrome.storage.local.set({aidlp_visual:{enabled:true,endpoint,model:'synthetic-vision-fixture'}});
      },`http://127.0.0.1:${ollama.address().port}`);
      await page.setViewport({width:1000,height:800});
      await page.goto(`https://chatgpt.com:${port}/vision`);await page.bringToFront();
      const deadline=Date.now()+45000;let cached;
      while(Date.now()<deadline){
        cached=await worker.evaluate(async key=>(await chrome.storage.local.get(key))[key],`aidlp_visual_locator:https://chatgpt.com:${port}`);
        if(cached)break;await sleep(250);
      }
      assert.ok(cached,'visual locator persisted');assert.deepEqual(cached.chain,['#unlabeled-editor']);
      assert.equal(visionImages.length,2,'calibration then one real tab capture');
      assert.ok(visionImages.every(images=>images.length===1&&images[0].startsWith('iVBOR')));
      await page.reload();await sleep(24000);
      assert.equal(visionImages.length,2,'cached locator avoids another capture');
    });
    console.log(`${count}/${count} installed-extension request cases passed; pace=${pace/1000}s; scanner=fixture`);
  }finally{if(browser)await browser.close();for(const ws of sockets.clients)ws.terminate();await new Promise(r=>sockets.close(r));await new Promise(r=>server.close(r));await new Promise(r=>ollama.close(r));}
})().catch(e=>{console.error(e);process.exitCode=1;});
