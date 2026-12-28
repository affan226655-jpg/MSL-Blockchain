const {JSDOM}=require('jsdom'),fs=require('fs'),crypto=require('crypto'),cp=require('child_process'),assert=require('assert');
const path=process.cwd()+'/wallet5/web/',source=f=>fs.readFileSync(path+f,'utf8'),wait=ms=>new Promise(f=>setTimeout(f,ms)),password=crypto.randomBytes(24).toString('hex')
require(path+'wasm_exec.js')
function wallet(){
 const w=new JSDOM(source('index.html'),{runScripts:'outside-only',url:'https://wallet.msl.invalid/'}).window
 Object.defineProperty(w,'crypto',{value:crypto.webcrypto})
 Object.assign(w,{TextEncoder,TextDecoder,fetch,AbortController,verifyMSL:global.verifyMSL,scrollTo:()=>{},Uint8Array})
 w.eval(source('shares.js'));w.eval(source('wallet.js'))
 const el=id=>w.document.getElementById(id)
 return {el,id:()=>w.localStorage.selected,set:(id,v)=>el(id).value=v,async tap(id){assert(!el(id).disabled,id);await el(id).onclick();if(el('status').className==='bad')throw Error(id+' '+el('status').textContent)}}
}
let proc
;(async()=>{
 const go=new Go(),wasm=await WebAssembly.instantiate(fs.readFileSync(path+'proof.wasm'),go.importObject);go.run(wasm.instance)
 const a=wallet(),b=wallet(),c=wallet()
 for(const x of [a,b]){x.set('pw',password);x.set('again',password);await x.tap('new')}
 await a.tap('backup');await a.tap('split');let parts=a.el('backuptext').value.split('\n');assert.equal(parts.length,3)
 c.set('restore',[parts[0],parts[2]].join('\n'));c.set('pw',password);await c.tap('import');assert.equal(c.id(),a.id());console.log('PASS encrypted backup shares restored 2/3')
 const dir=fs.mkdtempSync('/tmp/wallet6-'),out=fs.openSync(dir+'/log','w')
 console.log(dir);proc=cp.spawn('bash',['testnet/demo.sh',dir+'/n',a.id()],{stdio:['ignore',out,out]})
 let pin,net
 for(let i=0;i<60;i++){await wait(1000);const log=fs.readFileSync(dir+'/log','utf8');pin=log.match(/Validator pin (\w+)/)?.[1];net=log.match(/Network (\w+)/)?.[1];if(pin)break}
 assert(pin);await wait(12500)
 for(const x of [a,b]){await x.tap('settings');x.set('endpoint','http://127.0.0.1:31003');x.set('second','http://127.0.0.1:31043');x.set('pin',pin);x.set('networkid',net);await x.tap('connect')}
 assert(Number(a.el('balance').textContent)>=12500000);console.log('PASS dual signed RPC, genesis balance')
 const proof=await (await fetch('http://127.0.0.1:31003/v6/proof?id='+a.id())).json()
 const verify=(k=pin,h=1)=>verifyMSL(JSON.stringify(proof),net,k,a.id(),h)
 assert(verify());assert(!verify('f'.repeat(64)));assert(!verify(pin,proof.Meta.Height+1));proof.Rows[a.id()].Balance='2';assert(!verify());console.log('PASS rollback, wrong pin, modified balance rejected')
 const run=(...args)=>JSON.parse(cp.execFileSync('./msl',['sandbox81',dir+'/bank',...args],{encoding:'utf8'}))
 const quote=()=>run('quote',net,pin,a.id(),b.id(),'100000000','31003','31043')
 const check=q=>run('check',q.ID,'31003','31043')
 const q=quote(),other=quote()
 assert.equal(q.AEDFils,396);assert.equal(q.FeePaise,100)
 await wait(3500)
 assert.equal(check(q).Status,'AWAITING_TEST_MSL')
 for(let i=1;i<=2;i++){
 await a.tap('send');a.set('recipient',b.id());a.set('amount','1');if(i===1)a.set('guardian',b.id());await a.tap('review')
 await b.tap('approve');b.set('req',a.el('request').value);await b.tap('inspect');b.set('cpw',password);await b.tap('co');a.set('answer',b.el('reply').value);a.set('check',b.id().slice(-6));a.set('password',password);await a.tap('sign')
 assert(a.el('status').textContent.includes('Queued'));await wait(5500);await b.tap('back');await b.tap('refresh');assert.equal(b.el('balance').textContent,i+'.00000000');console.log('PASS co-approved transfer',i)
 if(i===1){
 const receipt=check(q);assert.equal(receipt.Status,'SIMULATED_PAYOUT');assert.deepEqual(check(q),receipt);assert.deepEqual(run('receipt',q.ID),receipt)
 assert.equal(check(other).Status,'AWAITING_TEST_MSL')
 console.log('PASS dual proof, simulated payout, persistent receipt, repeat check and duplicate prevention')
 if(process.env.MSL_RECEIPT)fs.writeFileSync(process.env.MSL_RECEIPT,JSON.stringify(receipt))
 }
 }
 console.log('Signer height',JSON.parse(fs.readFileSync(dir+'/n/v0/data/priv_validator_state.json')).height)
 const eco=await(await fetch("http://127.0.0.1:31003/v8/economy")).json();assert(eco.verified);assert(eco.signals.elapsed<600);assert.equal(eco.cap,"100000000000000000");assert.equal(eco.funds.future,"56000");console.log("PASS cap and future reserve",eco.funds.future);if(process.env.MSL_ECONOMY)fs.writeFileSync(process.env.MSL_ECONOMY,JSON.stringify(eco))
 const status=await (await fetch("http://127.0.0.1:31003/v7/status")).json();if(process.env.MSL_CAPTURE)fs.writeFileSync(process.env.MSL_CAPTURE,JSON.stringify(status));assert.equal(status.ledger.Fees,200000);assert.equal(status.ledger.Active,90000);console.log("PASS actual fee accounting",status.ledger.Active,status.ledger.Pending); const html=await(await fetch("http://127.0.0.1:31003/validators")).text();const ui=new JSDOM(html,{runScripts:"outside-only"}).window;Object.assign(ui,{fetch:p=>fetch("http://127.0.0.1:31003"+p),AbortSignal,setInterval:()=>{}});ui.eval(ui.document.querySelector("script").textContent);await wait(400);assert.equal(ui.document.querySelectorAll("#rows tr").length,4);console.log("PASS dashboard live rows",ui.document.getElementById("live").textContent)
 console.log('PASS verified wallet P2P finality')
})().catch(e=>{console.error(e);process.exitCode=1}).finally(()=>{proc?.kill();setTimeout(()=>process.exit(process.exitCode||0),800)})
