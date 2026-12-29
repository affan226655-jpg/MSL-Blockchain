// Disposable local integration fixture only. business23.sh makes a private copy.
const fs=require('fs'),crypto=require('crypto'),cp=require('child_process'),assert=require('assert')
const wait=ms=>new Promise(f=>setTimeout(f,ms)),rand=()=>crypto.randomBytes(32).toString('hex')
const run=(...args)=>cp.execFileSync('./msl',args,{encoding:'utf8'}).trim()
const wallet=()=>{
 const {privateKey,publicKey}=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'})
 const pub=publicKey.export({type:'spki',format:'der'}).subarray(-65)
 return {id:'p5'+crypto.createHash('sha256').update(pub).digest('base64url'),sign(t,msg){
 t.Ed=pub.toString('base64')
 t.signature=crypto.sign('sha256',msg,{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('hex')
 }}
}
assert(fs.existsSync('init.sh')&&!fs.existsSync('.git')&&!fs.existsSync('lab'),'Use business23.sh in a fresh temporary copy')
let proc
;(async()=>{
 const a=wallet(),b=wallet(),lab=process.cwd()+'/lab',dir=process.cwd()+'/business'
 const env={...process.env,MSL_LAB_ADDRESSES:[a.id,b.id,...Array.from({length:6},()=>wallet().id)].join(' '),MSL10_BASE:'37100'}
 cp.execFileSync('bash',['init.sh',lab,a.id],{env,stdio:'inherit'})
 const net=run('network-id',lab+'/v0'),pin=run('pin',lab+'/v0')
 for(const [file,key,v] of [['pay15.go','network15',net],['gateway16.go','pin15',pin]]){
 assert(/^[a-f0-9]{64}$/.test(v));fs.writeFileSync(file,fs.readFileSync(file,'utf8').replace(new RegExp('const '+key+' = "[0-9a-f]+"'),'const '+key+' = "'+v+'"'))}
 cp.execFileSync('go',['build','-o','msl','.'],{stdio:'inherit'})
 for(const k of ['S0','S1','S2','MASTER','SIM','WALLET'])process.env['MSL23_'+k]=rand()
 const biz=(...args)=>run('business23',dir,...args)
 run('business23','offline','setup',a.id,'12')
 biz('init','offline/manifest.v23');biz('review',rand())
 const checkout=biz('rotate','checkout'),read=biz('rotate','read')
 // Enable reconciliation on the observer alone.
 fs.writeFileSync('local.sh',fs.readFileSync('testnet/local11.sh','utf8').replace(' ./msl chain',' if [[ "$i" = 8 ]];then export MSL23_DIR="$D/../business";fi\n ./msl chain'))
 const log=fs.openSync('log','w')
 proc=cp.spawn('bash',['local.sh',lab],{env,stdio:['ignore',log,log]})
 const base='http://127.0.0.1:37183'
 const account=async id=>(await fetch(base+'/v5/account?id='+id)).json()
 const post=async(url,data,token='')=>{
 const r=await fetch(base+url,{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+token},body:JSON.stringify(data)})
 if(!r.ok)throw Error(url+' '+r.status)
 return r.json()}
 for(let i=0;i<60;i++){await wait(700);try{if((await account(a.id)).height>4)break}catch{}}
 for(const Kind of ['register','verify']){
 const s=await account(a.id)
 fs.writeFileSync('action.json',JSON.stringify({Kind,Terms:{ID:'register01',Merchant:a.id,Expiry:500}}))
 const {item,message}=JSON.parse(run('pay-bytes15','action.json',a.id,String(s.nonce),s.fee))
 a.sign(item.Transfer,Buffer.from(message,'base64'))
 if(Kind==='verify'){
 fs.writeFileSync('item.json',JSON.stringify(item))
 item.Pay.Votes=Array.from({length:6},(_,i)=>JSON.parse(run('pay-review15','item.json',String(s.epoch),lab+'/v'+i+'/operator.key')))
 }
 await post('/v5/submit',item);await wait(4200)
 assert.equal((await account(a.id)).nonce,s.nonce+1);console.log('PASS',Kind)
 }
 const q={ID:'checkout_001',Amount:'100000000',Asset:'MSL',Payer:b.id,TTL:100}
 const o=await post('/v23/create',q,checkout)
 function restore(index){
 run('business23','offline','export',String(index),index+'.v23')
 const w=JSON.parse(fs.readFileSync(index+'.v23'))

 const decode=v=>Buffer.from(v,'base64'),box=decode(w.box)
 const key=crypto.pbkdf2Sync(process.env.MSL23_WALLET,decode(w.salt),600000,32,'sha256')
 const cipher=crypto.createDecipheriv('aes-256-gcm',key,decode(w.iv))
 cipher.setAAD(Buffer.from(w.address));cipher.setAuthTag(box.subarray(-16))
 const k=crypto.createPrivateKey({key:Buffer.concat([cipher.update(box.subarray(0,-16)),cipher.final()]),format:'der',type:'pkcs8'})
 assert(crypto.createPublicKey(k).export({type:'spki',format:'der'}).subarray(-65).equals(decode(w.pub)))
 return {id:w.address,sign(t,msg){
 t.Ed=w.pub
 t.signature=crypto.sign('sha256',msg,{key:k,dsaEncoding:'ieee-p1363'}).toString('hex')
 }}
 }
 const child=restore(o.Index),warm=restore(0)
 assert.equal(child.id,o.Address)
 const {fee,nonce}=await account(b.id)
 const t={from:b.id,to:o.Address,value:q.Amount,fee,nonce}
 b.sign(t,Buffer.from(JSON.stringify([net,b.id,o.Address,q.Amount,nonce,fee])))
 await post('/v5/submit',{Transfer:t})
 await wait(10500)
 const audit=JSON.parse(biz('audit','MSL'))
 assert.equal(audit.orders[q.ID].Status,'settled')
 assert.equal((await post('/v23/order',{ID:q.ID},read)).Received,q.Amount)
 const proof=await post('/v23/proof',{},read)
 fs.writeFileSync('proof.v23',JSON.stringify(proof))
 const verify=()=>JSON.parse(run('business23','proof.v23','verify',audit.manifest,audit.nativeJournalHash,String(audit.report.height)))
 assert.equal(verify().watched,q.Amount)
 console.log('PASS independent native reserve and liability verification')
 for(let i=0;i<9;i++){
 const s=await (await fetch('http://127.0.0.1:'+(37103+10*i)+'/v5/account?id='+o.Address)).json()
 assert.equal(s.balance,q.Amount)}
 console.log('PASS MSL23 child wallet, signed payment, automatic settlement, 9 account balances')
 const cases=biz('rotate','cases'),refund=biz('rotate','refund')
 const held=await post('/v23/dispute',{ID:q.ID,Reason:rand()},cases)
 assert.equal(held.Status,'disputed')
 fs.writeFileSync('refund.json',biz('challenge',q.ID))
 const Parts=['S0','S2'].map(name=>{
 run('business23','offline','sign',name,'refund.json',name+'.sig')
 return JSON.parse(fs.readFileSync(name+'.sig'))})
 const approved=await post('/v23/approve',{ID:q.ID,Parts},refund)
 assert.equal(approved.Status,'refund_authorized')
 async function send(from,to,value){
 const {fee,nonce}=await account(from.id)
 const tx={from:from.id,to,value,nonce,fee}
 from.sign(tx,Buffer.from(JSON.stringify([net,from.id,to,value,nonce,fee])))
 await post('/v5/submit',{Transfer:tx});await wait(4200)
 }
 await send(a,warm.id,'10000000')
 await send(warm,o.Address,'1000000')
 await send(child,b.id,q.Amount)
 await wait(3000)
 const end=await post('/v23/order',{ID:q.ID},read)
 assert.equal(end.Status,'refunded')
 assert.equal(end.Refunded,q.Amount)
 assert.equal((await post('/v23/report',{Asset:'MSL'},read)).openLiabilities,'0')
 console.log('PASS 2 of 3 approval, fee funding, signed refund and reconciliation')
})().catch(e=>{console.error(e.stack);process.exitCode=1}).finally(()=>{if(proc)proc.kill('SIGTERM')})
