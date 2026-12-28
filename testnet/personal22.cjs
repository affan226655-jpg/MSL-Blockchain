const {JSDOM}=require('jsdom'),fs=require('fs'),crypto=require('crypto'),cp=require('child_process'),assert=require('assert');
const path=process.cwd()+'/wallet5/web/',source=f=>fs.readFileSync(path+f,'utf8'),wait=ms=>new Promise(f=>setTimeout(f,ms)),password=crypto.randomBytes(24).toString('hex')
require(path+'wasm_exec.js')
function wallet(){
 const w=new JSDOM(source('index.html'),{runScripts:'outside-only',url:'https://wallet.msl.invalid/'}).window
 Object.defineProperty(w,'crypto',{value:crypto.webcrypto})
 Object.assign(w,{TextEncoder,TextDecoder,fetch,AbortController,AbortSignal,verifyMSL:global.verifyMSL,scrollTo:()=>{},Uint8Array})
 w.eval(source('vendor.min.js'));w.eval(source('shares.js'));w.eval(source('wallet.js'))
 const el=id=>w.document.getElementById(id)
 return {w,el,id:()=>w.localStorage.selected,set:(id,v)=>el(id).value=v,async tap(id){assert(!el(id).disabled,id);await el(id).onclick();if(el('status').className==='bad')throw Error(id+' '+el('status').textContent)}}
}
let proc
;(async()=>{
 const go=new Go(),wasm=await WebAssembly.instantiate(fs.readFileSync(path+'proof.wasm'),go.importObject);go.run(wasm.instance)
 const a=wallet(),b=wallet(),c=wallet()
 for(const x of [a,b]){x.set('pw',password);x.set('again',password);await x.tap('new')}
 const run=(...args)=>cp.execFileSync('./msl',args,{encoding:'utf8'}).trim()
 const lab=process.cwd()+'/lab'
 const env={...process.env,MSL_LAB_ADDRESSES:[a.id(),b.id(),...Array.from({length:6},()=> 'p5'+crypto.randomBytes(32).toString('base64url'))].join(' '),MSL10_BASE:'36100'}
 cp.execFileSync('bash',['init.sh',lab,a.id()],{env,stdio:'inherit'})
 const net=run('network-id',lab+'/v0'),pin=run('pin',lab+'/v0')
 for(let [file,key,v] of [['pay15.go','network15',net],['gateway16.go','pin15',pin]]){
 assert(/^[a-f0-9]{64}$/.test(v));fs.writeFileSync(file,fs.readFileSync(file,'utf8').replace(new RegExp('const '+key+' = "[0-9a-f]+"'),'const '+key+' = "'+v+'"'))}
 cp.execFileSync('go',['build','-o','msl','.'],{stdio:'inherit'})
 const log=fs.openSync('log','w')
 proc=cp.spawn('bash',['testnet/local11.sh',lab],{env,stdio:['ignore',log,log]})
 for(let i=0;i<60;i++){await wait(700);try{if((await (await fetch('http://127.0.0.1:36103/v11/shards')).json()).height>4)break}catch{}}
 for(const x of [a,b]){await x.tap('settings');x.set('endpoint','http://127.0.0.1:36103');x.set('second','http://127.0.0.1:36143');x.set('pin',pin);x.set('networkid',net);await x.tap('connect');await x.tap('p2p22')}
 const pinCode=String(crypto.randomInt(10000000,99999999))
 a.set('pin22',pinCode);a.set('again22',pinCode);await a.tap('setpin22')
 a.set('privateId22',b.id());a.set('local22','private example');a.set('secret22',password);await a.tap('save22')
 assert(!JSON.stringify(a.w.localStorage).includes('private example'))
 a.set('secret22',password);await a.tap('read22');assert.equal(a.el('local22').value,'private example')
 const act=async(x,k,to,dest,amount='',ref='',time='')=>{
 x.set('kind22',k);x.el('kind22').onchange()
 for(const [key,v] of Object.entries({to,value:amount,ref,at:time}))x.set(key+'22',v)
 await x.tap('review22');x.set('confirm22',dest.slice(-6));if(Number(amount)>5){
 x.set('pw22',password);x.set('pin22','00000000');await assert.rejects(x.tap('sign22'),/PIN rejected/);x.set('pin22',pinCode)
 }
 x.set('pw22',password);await x.tap('sign22');await x.tap('submit22')
 console.log('queued',k);await wait(3700);await x.tap('refresh22')
 }
 await act(b,'register','rahul@msl',b.id());assert(b.el('profile22').textContent.includes('rahul@msl'))
 await act(a,'pay','rahul@msl',b.id(),'1')
 const tm=new Date(Date.now()+3600000).toISOString().slice(0,16)
 await act(b,'request',b.id(),b.id(),'2','',tm)
 const canvas=require('@napi-rs/canvas').createCanvas(360,360)
 canvas.style={}
 const qr='msl22:'+net+':'+b.id()+':1:200000000:'+Math.floor(Date.parse(tm)/1000)
 await b.w.MSLqr.toCanvas(canvas,qr,{width:360,margin:4})
 assert.equal(a.w.scanMSL(canvas.getContext('2d').getImageData(0,0,360,360).data,360,360).data,qr)
 console.log('PASS encrypted contact and QR encode/decode')
 await act(a,'invoice','100000001',b.id(),'2','1')
 await act(a,'hold',b.id(),b.id(),'3','',tm)
 await act(b,'accept',a.id(),a.id(),'','2')
 await act(a,'release',b.id(),b.id(),'3','2')
 await act(a,'india-uae',b.id(),b.id(),'1')
 await act(a,'pay','100000001',b.id(),'6')
 for(let i=0;i<9;i++){const s=await (await fetch('http://127.0.0.1:'+(36103+i*10)+'/v5/account?id='+b.id())).json();assert.equal(s.history.length,5);assert.equal(s.history.reduce((sum,t)=>sum+Number(t.Amount),0),1300000000)}
 console.log('PASS 9 nodes and dual-proof wallet, 13 test MSL')
})().catch(e=>{console.error(e.stack);process.exitCode=1}).finally(()=>{if(proc)proc.kill('SIGTERM')})
