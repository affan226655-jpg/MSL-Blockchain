// Dedicated disposable test networks only. Keys live in memory for this session.
const fs=require('node:fs'),crypto=require('node:crypto'),cp=require('node:child_process'),assert=require('node:assert')
require(process.cwd()+'/wallet5/web/wasm_exec.js')
const sleep=t=>new Promise(f=>setTimeout(f,t))
function account(){
 const k=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'})
 const raw=k.publicKey.export({type:'spki',format:'der'}).subarray(-65)
 return {key:k.privateKey,Ed:raw.toString('base64'),id:'p5'+crypto.createHash('sha256').update(raw).digest('base64url')}
}
const dir=fs.mkdtempSync('/tmp/msl-10-'),kids=[]
const lane=id=>crypto.createHash('sha256').update(id).digest()[0]&1
function pick(i){for(;;){let a=account();if(lane(a.id)===i)return a}}
const send=[0,1].map(i=>Array.from({length:4},()=>pick(i))),dest=send.map((a,i)=>a.map(()=>pick(i).id))
const api=(i,j=0)=>'http://127.0.0.1:'+(31003+100*i+10*j)
const run=(...a)=>cp.execFileSync('./msl',a,{encoding:'utf8'}).trim()
async function until(fn){for(let n=0;n<180;n++){try{if(await fn())return}catch(e){if(n==179)throw e}await sleep(500)}throw Error('timeout')}
async function status(i){return (await fetch(api(i)+'/v9/storage',{signal:AbortSignal.timeout(2000)})).json()}
async function proof(i,j,id){
 const raw=await (await fetch(api(i,j)+'/v6/proof?id='+id,{signal:AbortSignal.timeout(4000)})).text()
 return JSON.parse(verifyMSL(raw,config[i].network,config[i].pin,id,1))
}
let config
function start(i,restart=false){
 let home=dir+'/g'+i,log=fs.openSync(home+'.log','a')
 let env={...process.env,MSL10_BASE:String(31000+100*i),MSL10_FAST:'disposable',MSL_LAB_ADDRESSES:send[i].map(a=>a.id).join(' '),MSL_BACKUP_KEY:dir+'/key'+i,MSL_LAB_REPLICA_ROOT:dir+'/copy'+i}
 if(!restart)fs.writeFileSync(env.MSL_BACKUP_KEY,crypto.randomBytes(32),{mode:0o600})
 kids[i]=cp.spawn('bash',restart?['testnet/local.sh',home]:['testnet/demo.sh',home,send[i][0].id],{env,stdio:['ignore',log,log]})
}
async function stop(i){let p=kids[i];if(!p||p.exitCode!==null||p.signalCode)return;await new Promise(r=>{p.once('exit',r);p.kill()})}
function packet(i,j,nonce,fee,to=dest[i][j]){
 const {key,Ed,id:from}=send[i][j],t={from,to,nonce,fee,value:'100',Ed}
 t.signature=crypto.sign('sha256',Buffer.from(JSON.stringify([config[i].network,from,to,t.value,nonce,fee])),{key,dsaEncoding:'ieee-p1363'}).toString('hex')
 return JSON.stringify({Transfer:t})
}
const route=(input,file='routes')=>new Promise((resolve,reject)=>{
 let p=cp.execFile('./msl10',['route',dir+'/'+file],(e,o)=>e?reject(e):resolve(o));p.stdin.end(input)
})
async function main(){
 console.log('Disposable lab',dir)
 const go=new Go(),w=await WebAssembly.instantiate(fs.readFileSync('wallet5/web/proof.wasm'),go.importObject);go.run(w.instance)
 start(0);start(1)
 await Promise.all([0,1].map(i=>until(async()=> (await status(i)).height>5)))
 config=[0,1].map(i=>({network:run('network-id',dir+'/g'+i+'/v0'),pin:run('pin',dir+'/g'+i+'/v0'),url:api(i)}))
 assert.notEqual(config[0].network,config[1].network)
 const sets=[0,1].map(i=>JSON.parse(fs.readFileSync(dir+'/g'+i+'/v0/config/genesis.json')).validators.map(x=>x.address))
 assert.equal(new Set(sets.flat()).size,8)
 fs.writeFileSync(dir+'/routes',JSON.stringify(config))
 console.log('PASS independent genesis, eight distinct validators')
 const fee=(await proof(0,0,send[0][0].id)).fee
 await assert.rejects(route(packet(0,0,0,fee,dest[1][0])),/cross-group/)
 fs.writeFileSync(dir+'/wrong',JSON.stringify([...config].reverse()))
 await assert.rejects(route(packet(0,0,0,fee),'wrong'),/integrity/)
 console.log('PASS cross-group and wrong-network rejection')
 let rounds=Number(process.env.ROUNDS10||8);assert(Number.isSafeInteger(rounds)&&rounds>0&&rounds<=1000)
 const begin=performance.now()
 for(let k=0;k<rounds;k++){
 await Promise.all(send.map(async(a,i)=>{
 const s=await proof(i,0,a[0].id)
 await Promise.all(a.map((_,j)=>route(packet(i,j,k,s.fee))))
 await until(async()=> (await Promise.all([0,1,2,3,4].map(j=>proof(i,j,a[j%4].id)))).every(r=>r.nonce===k+1))
 }))
 }
 for(let i=0;i<2;i++)for(let j=0;j<5;j++)for(let id of dest[i])assert.equal((await proof(i,j,id)).balance,String(100*rounds))
 let seconds=(performance.now()-begin)/1000
 console.log(JSON.stringify({nodes:10,groups:2,confirmed:rounds*8,seconds,verifiedPerSecond:rounds*8/seconds}))
 await stop(0);const h=(await status(1)).height
 await until(async()=> (await status(1)).height>=h+4)
 start(0,true);await until(async()=> (await status(0)).height>=64)
 assert.equal((await proof(0,4,dest[0][0])).balance,String(100*rounds))
 console.log('PASS isolated outage, progress on group 1, restart and balance verification on group 0')
}
main().catch(e=>{console.error(e);process.exitCode=1}).finally(async()=>{await Promise.all([0,1].map(stop));process.exit(process.exitCode||0)})
