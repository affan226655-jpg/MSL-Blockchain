// Dedicated disposable test networks only. Keys live in memory for this session.
const fs=require('node:fs'),crypto=require('node:crypto'),cp=require('node:child_process'),assert=require('node:assert')
require(process.cwd()+'/wallet5/web/wasm_exec.js')
const sleep=t=>new Promise(f=>setTimeout(f,t))
function account(){
 const k=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'})
 const raw=k.publicKey.export({type:'spki',format:'der'}).subarray(-65)
 return {key:k.privateKey,Ed:raw.toString('base64'),id:'p5'+crypto.createHash('sha256').update(raw).digest('base64url')}
}
const dir=fs.mkdtempSync('/tmp/msl11-'),home=dir+'/lab'
const pick=i=>{for(;;){const a=account();if((Buffer.from(a.id.slice(2),'base64url')[0]&3)===i)return a}}
const send=Array.from({length:8},(_,i)=>pick(i%4)),dest=send.map((_,i)=>pick((i+1)%4).id)
const api=i=>'http://127.0.0.1:'+(31003+10*i)
const run=(...args)=>cp.execFileSync('./msl',args,{encoding:'utf8'}).trim()
let child,net,pin
async function until(fn){let err;for(let i=0;i<240;i++){try{if(await fn())return}catch(e){err=e}if(child.exitCode!=null)throw Error('node exited');await sleep(500)}throw err||Error('timeout')}
const get=async(i,path='/v11/shards')=>(await fetch(api(i)+path,{signal:AbortSignal.timeout(4000)})).json()
async function proof(i,id){const r=await fetch(api(i)+'/v6/proof?id='+id);return JSON.parse(verifyMSL(await r.text(),net,pin,id,1))}
function pay(i,nonce,fee,value='101'){
 const {id:from,Ed,key}=send[i],to=dest[i]
 const signature=crypto.sign('sha256',Buffer.from(JSON.stringify([net,from,to,value,nonce,fee])),{key,dsaEncoding:'ieee-p1363'}).toString('hex')
 return {Transfer:{from,to,value,fee,nonce,Ed,signature}}
}
const post=async(packet,i=8)=> (await fetch(api(i)+'/v5/submit',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(packet),signal:AbortSignal.timeout(10000)})).status
async function stop(){if(!child||child.exitCode!=null||child.signalCode)return;await new Promise(r=>{child.once('exit',r);child.kill()})}
async function main(){
 console.log(dir)
 const go=new Go(),w=await WebAssembly.instantiate(fs.readFileSync('wallet5/web/proof.wasm'),go.importObject);go.run(w.instance)
 const log=fs.openSync(dir+'/live.log','a')
 fs.writeFileSync(dir+'/key',crypto.randomBytes(32),{mode:0o600})
 const env={...process.env,MSL_BACKUP_KEY:dir+'/key',MSL10_BASE:'31000',MSL10_FAST:'disposable',MSL_LAB_ADDRESSES:send.map(x=>x.id).join(' ')}
 child=cp.spawn('bash',['testnet/demo11.sh',home,send[0].id],{env,stdio:['ignore',log,log]})
 await until(async()=> (await get(8)).height>=5)
 net=run('network-id',home+'/v0');pin=run('pin',home+'/v0')
 const init=await get(8);assert.equal(init.plan.Count,2);assert.equal(new Set(init.committees.flat()).size,8)
 console.log('PASS 8 validators, 1 observer, two committees and one network')
 const before=await proof(8,send[0].id),fee=before.fee
 const tx=pay(0,0,fee)
 assert.equal(await post({...tx,Certificate:{Revision:init.plan.Revision,Votes:[]}}),409)
 assert.equal(await post(pay(0,8,fee)),409)
 assert.equal((await proof(8,send[0].id)).nonce,0)
 console.log('PASS missing approvals and invalid nonce rejected')
 await until(async()=> (await get(8)).height%8<3)
 let codes=await Promise.all([0,1,2,3].map(i=>post(pay(i,0,fee))))
 console.log('submit',codes);assert(codes.every(c=>c===202))
 let count=0
 await until(async()=> {let r=await get(8);if(count++%6===0)console.log(r.height,JSON.stringify(r.plan));return r.plan.Count===4})
 let split=await get(8);assert.equal(split.plan.Cross,4);assert.equal(split.plan.Splits,1)
 console.log('PASS split 2 to 4 and committee reassignment')
 assert.equal(await post(tx),409)
 await until(async()=> (await get(8)).plan.Merges>=1)
 console.log('PASS replay rejected and merge 4 to 2')
 await until(async()=> (await get(8)).height>=67)
 const state=await get(8);assert(state.plan.Revision>3);assert.equal(state.plan.Count,2)
 console.log('PASS epoch rotation')
 assert.equal(await post(pay(0,1,fee)),202)
 await until(async()=> (await proof(8,dest[0])).balance==='202')
 for(let j=0;j<9;j++){
 const s=await get(j),e=await get(j,'/v8/economy')
 assert(s.verified&&e.verified&&s.network===net&&e.cap==='100000000000000000')
 assert.equal(s.balances.reduce((v,x)=>v+BigInt(x),0n),BigInt(s.liquid))
 assert.equal(BigInt(e.liquid)+BigInt(e.burned)+Object.values(e.funds).reduce((v,x)=>v+BigInt(x),0n),BigInt(e.cap))
 assert.equal((await proof(j,dest[0])).balance,'202')
 assert.equal((await proof(j,send[0].id)).nonce,2)
 }
 console.log('PASS signed proofs and 100 crore supply on all nine nodes')
 await until(async()=> (await get(8)).height>=131)
 const root=async h=>(await (await fetch('http://127.0.0.1:31001/commit?height='+h)).json()).result.signed_header.header.app_hash.toLowerCase()
 const a=await root(65),b=await root(129)
 await stop();process.env.MSL_BACKUP_KEY=dir+'/key'
 const fresh=dir+'/fresh',delta=dir+'/delta.gz';fs.mkdirSync(fresh)
 fs.copyFileSync(home+'/v0/founding.json',fresh+'/founding.json')
 run('restore6',fresh,home+'/v0/msl6-'+net+'-64.archive',a)
 console.log(run('delta11',home+'/v0','64','128',delta))
 function reject(hash){assert.notEqual(cp.spawnSync('./msl',['sync11',fresh,delta,hash]).status,0)}
 reject(a);assert.equal(JSON.parse(run('storage9',fresh)).appHash,a)
 console.log(run('sync11',fresh,delta,b))
 reject(b);assert.equal(JSON.parse(run('storage9',fresh)).appHash,b)
 console.log('PASS incremental sync 64 to 128, wrong root and replay rejected')
}
main().catch(e=>{console.error(e);process.exitCode=1}).finally(async()=>{await stop();process.exit(process.exitCode||0)})
