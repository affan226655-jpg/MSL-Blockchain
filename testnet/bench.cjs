// Dedicated disposable test networks only. Keys live in memory for this session.
const fs=require('node:fs'),crypto=require('node:crypto'),cp=require('node:child_process'),assert=require('node:assert')
require(process.cwd()+'/wallet5/web/wasm_exec.js')
const sleep=t=>new Promise(f=>setTimeout(f,t))
function account(){
 const k=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'})
 const raw=k.publicKey.export({type:'spki',format:'der'}).subarray(-65)
 return {key:k.privateKey,Ed:raw.toString('base64'),id:'p5'+crypto.createHash('sha256').update(raw).digest('base64url')}
}
const senders=Array.from({length:4},account),dest=senders.map(()=>account().id)
let proc,net,pin,urls
async function verified(url,id){
 const r=await fetch(url+'/v6/proof?id='+id,{redirect:'error',signal:AbortSignal.timeout(8000)})
 assert(r.ok,'proof unavailable '+r.status)
 const raw=await r.text()
 assert(raw.length<4194304)
 return JSON.parse(verifyMSL(raw,net,pin,id,1))
}
async function run(){
 const go=new Go(),w=await WebAssembly.instantiate(fs.readFileSync('wallet5/web/proof.wasm'),go.importObject);go.run(w.instance)
 if(process.argv[2]){
 console.log('Fund these disposable test addresses with 1 test MSL each, then create the configuration file',senders.map(x=>x.id))
 while(!fs.existsSync(process.argv[2]))await sleep(1500)
 ;({net,pin,urls}=JSON.parse(fs.readFileSync(process.argv[2])))
 assert(urls.length>=4&&urls.length<=10&&urls.every(u=>new URL(u).protocol==='https:'))
 }else{
 const d=fs.mkdtempSync('/tmp/mslbench-'),out=fs.openSync(d+'/log','w')
 console.log('Local lab',d)
 proc=cp.spawn('bash',['testnet/demo.sh',d+'/lab',senders[0].id],{stdio:['ignore',out,out],env:{...process.env,MSL_LAB_ADDRESSES:senders.map(x=>x.id).join(' ')}})
 for(let j=0;j<60&&!pin;j++){await sleep(1000);const log=fs.readFileSync(d+'/log','utf8');pin=log.match(/Validator pin (\w+)/)?.[1];net=log.match(/Network (\w+)/)?.[1]}
 assert(pin);urls=[0,1,2,3,4].map(i=>'http://127.0.0.1:'+(31003+10*i));await sleep(12000)
 }
 const rounds=4,start=performance.now()
 for(let i=0;i<rounds;i++){
 await Promise.all(senders.map(async({key,Ed,id:from},j)=>{
 const url=urls[j],s=await verified(url,from),t={from,to:dest[j],nonce:i,fee:s.fee,value:'100',Ed}
 assert.equal(s.nonce,i)
 t.signature=crypto.sign('sha256',Buffer.from(JSON.stringify([net,from,t.to,t.value,i,t.fee])),{key,dsaEncoding:'ieee-p1363'}).toString('hex')
 const r=await fetch(url+'/v5/submit',{method:'POST',redirect:'error',headers:{'Content-Type':'application/json'},body:JSON.stringify({Transfer:t}),signal:AbortSignal.timeout(8000)})
 assert.equal(r.status,202)
 }))
 let ready=false
 for(let n=0;n<12&&!ready;n++){
 await sleep(950)
 const result=await Promise.all(urls.map((url,j)=>verified(url,senders[j%4].id)))
 ready=result.every(s=>s.nonce===i+1)
 }
 assert(ready,'settlement timeout')
 }
 for(const u of urls)for(const id of dest)assert.equal((await verified(u,id)).balance,String(100*rounds))
 const secs=(performance.now()-start)/1000
 console.log(JSON.stringify({nodes:urls.length,confirmed:4*rounds,seconds:secs,verifiedPaymentsPerSecond:4*rounds/secs}))
}
run().catch(e=>{console.error(e);process.exitCode=1}).finally(()=>{proc?.kill();setTimeout(()=>process.exit(process.exitCode||0),750)})
