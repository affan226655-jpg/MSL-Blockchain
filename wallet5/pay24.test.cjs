// Run with CHROME set to a local Chromium executable.
const {chromium}=require('playwright-core'),http=require('node:http'),fs=require('node:fs'),assert=require('node:assert/strict'),crypto=require('node:crypto')
const server=http.createServer((req,res)=>{
 const file=req.url==='/'?'index.html':req.url.slice(1)
 if(!/^[a-z0-9_.]+$/.test(file)||!fs.existsSync(__dirname+'/web/'+file)){res.writeHead(404);return res.end()}
 res.setHeader('Content-Type',file.endsWith('js')?'application/javascript':file.endsWith('css')?'text/css':file.endsWith('wasm')?'application/wasm':'text/html')
 fs.createReadStream(__dirname+'/web/'+file).pipe(res)
})
server.listen(0,'127.0.0.1',async()=>{
 let browser
 try{
 browser=await chromium.launch({executablePath:process.env.CHROME,headless:true,args:['--disable-dev-shm-usage']})
 const errors=[],url='http://127.0.0.1:'+server.address().port
 const open=async(width=390)=>{
 const p=await browser.newPage({viewport:{width,height:844}})
 p.on('pageerror',e=>(console.error(e.message),errors.push(e.message)))
 p.setDefaultTimeout(10000)
 await p.goto(url);return p
 }
 const p=await open(),pw=crypto.randomBytes(20).toString('hex')
 await p.click('#start24');await p.fill('#label','Everyday');await p.fill('#pw',pw);await p.fill('#again',pw);await p.click('#new')
 await p.waitForSelector('#home')
 const address=await p.evaluate(()=>localStorage.selected)
 assert.match(address,/^p5[\w-]{43}$/)
 await p.click('#receive')
 const qr=await p.locator('#qr').screenshot()
 await p.click('#back');await p.click('#toScan24')
 await p.setInputFiles('#pic24',{name:'payment.png',mimeType:'image/png',buffer:qr})
 await p.waitForSelector('#out');assert.equal(await p.inputValue('#recipient'),address)
 await p.click('#back');await p.click('#toMe24');await p.click('#backup');await p.click('#split')
 await p.waitForFunction(()=>document.querySelector('#backuptext').value.startsWith('MSL6.'))
 const shares=(await p.inputValue('#backuptext')).split('\n')
 const r=await open(320);await r.click('#restore24');await r.fill('#restore',[shares[0],shares[2]].join('\n'));await r.fill('#pw',pw);await r.click('#import')
 await r.waitForSelector('#home');assert.equal(await r.evaluate(()=>localStorage.selected),address)
 await p.click('#back');await p.click('#theme24')
 for(const [nav,id] of [['toWallet36','wallet36'],['toScan24','scan24'],['toAct24','activity24'],['toMe24','profile24'],['toHome24','home']]){
 await r.click('#'+nav);await r.waitForSelector('#'+id)
 assert(await r.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),id)
 }
 await r.click('#request24');assert.equal(await r.inputValue('#kind22'),'request')
 await r.click('#back');await r.click('#repeat24');assert.equal(await r.inputValue('#kind22'),'schedule')
 await p.click('#toHome24');await p.click('#shop36');await p.click('#dev36 summary')
 const network=crypto.randomBytes(32).toString('hex')
 await p.evaluate(n=>localStorage.network=n,network)
 await p.click('#show24');assert.match(await p.textContent('#status'),/amount above/)
 await p.fill('#price36','2.75');await p.fill('#buyer36','Guest')
 await p.click('#make36');await p.waitForSelector('#qr36')
 const bill=await p.locator('#qr36').screenshot()
 await r.evaluate(n=>localStorage.network=n,network)
 await r.click('#back');await r.click('#toScan24')
 await r.setInputFiles('#pic24',{name:'bill.png',mimeType:'image/png',buffer:bill})
 await r.waitForSelector('#out');assert.equal(await r.inputValue('#amount'),'2.75')
 await r.click('#back')
 const o={Status:'open',Asset:'MSL',Amount:'120000000',Received:'0',ID:'counter_0001',Address:'p5'+crypto.randomBytes(32).toString('base64url'),Payer:address,Start:5,Expiry:80}
 await p.fill('#invoice24',JSON.stringify(o));await p.click('#show24');await p.waitForSelector('#checkout24')
 const code=await p.locator('#code24').screenshot()
 await p.click('#back');await p.click('#toScan24');await p.setInputFiles('#pic24',{name:'checkout.png',mimeType:'image/png',buffer:code})
 await p.waitForSelector('#out');assert.equal(await p.inputValue('#amount'),'1.20000000')
 assert.equal(await p.inputValue('#recipient'),o.Address)
 await p.click('#review');await p.waitForSelector('#status.bad')
 assert.equal(await p.isVisible('#confirm'),false)
 assert.equal(await p.evaluate(()=>getComputedStyle(document.querySelector('#status')).position),'static')
 await p.click('#back');await p.click('#toMe24');await p.click('#advanced36 summary');await p.click('#p2p22')
 assert.equal(await p.isVisible('#sign22'),false)
 assert.equal(await p.isVisible('#submit22'),false)
 await p.click('#actionName');await p.click('#actionsList button:text("Freeze account")')
 assert.equal(await p.inputValue('#kind22'),'freeze')
 await p.click('#back');await p.click('#wallets24')
 await p.click('[data-mode=restore]');assert(await p.isHidden('#again'))
 await p.click('#back');assert(await p.isVisible('#profile24'))
 // Make the previous account's proof arrive last. No network requests or signing.
 await r.evaluate(async()=>{
  const a=current,b={address:'p5'+'A'.repeat(43),label:'Second'}
  Object.assign(localStorage,lab28)
  let finish
  const sample={net:lab28.network,history:[],height:10,limit:{},validators:8}
  state=x=>x===a?new Promise(resolve=>finish=()=>resolve({...sample,balance:'500000000'})):Promise.resolve({...sample,balance:'700000000'})
  list=[a,b];render()
  $('accounts').value=b.address;$('accounts').onchange()
  await Promise.resolve();finish();await Promise.resolve()
 })
 assert.equal(await r.textContent('#balance'),'7.00')
 // Index views cannot fall back to account RPC, including on a miss.
 await r.evaluate(async()=>{
 const previous=state, gateway=gateway28,proof=proof24,paths=[]
 let rpc=0
 try{
 state=async()=>{rpc++;throw Error('unexpected proof call')}
 gateway28=async path=>{paths.push(path);return {...lab28,indexed_height:123,status:'synced',data:path.startsWith('/v1/transactions')?[]:{Address:current.address},transactions:[]}}
 page('activity24');await $('update24').onclick()
 if(!$('indexed40').textContent.includes('Block 123'))throw Error('indexed activity missing')
 await $('explore28').onclick();$('query28').value=current.address;await $('search28').onclick()
 gateway28=async()=>{throw Error('unavailable')}
 await $('search28').onclick()
 if(paths.length!==3||paths.some(p=>!p.startsWith('/v1/'))||rpc||proof!==proof24)throw Error('index isolation failed')
 }finally{state=previous;gateway28=gateway;page('home')}
 })
 await r.evaluate(async()=>{
 const h={From:current.address,To:'p5'+'B'.repeat(43),ID:'a'.repeat(64),Amount:'275000000',Fee:'100000',Height:10}
 state=async()=>({balance:'700000000',net:lab28.network,history:[h],height:11,limit:{},validators:8})
 await sync()
 })
 await r.click('#recent36 button')
 assert.equal(await r.textContent('#total36'),'2.75 MSL')
 assert(await r.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
 await r.click('#again36');assert.equal(await r.inputValue('#recipient'),'p5'+'B'.repeat(43))
 await r.click('#back')
 await r.evaluate(async()=>{
 const h={From:'p5'+'C'.repeat(43),To:current.address,ID:'b'.repeat(64),Amount:'220000000',Fee:'100000',Height:12}
 state=async()=>({balance:'920000000',net:lab28.network,history:[h],height:12,limit:{},validators:8})
 await sync()
 })
 await r.click('#recent36 button');await r.click('#record36')
 assert.equal(await r.textContent('#sum36'),'1 recorded · 2.20 MSL')
 await r.click('#back');await r.click('#recent36 button')
 assert(await r.isDisabled('#record36'))
 await r.evaluate(()=>{window.MSL={action:(k,body)=>window.preview36={k,body}}})
 await r.click('#pdf36')
 assert(await r.evaluate(()=>window.preview36.k==='pdf'&&window.preview36.body.includes('2.20 MSL')))
 await r.click('#share36')
 assert(await r.evaluate(()=>window.preview36.k==='share'))
 // Sign locally against a simulated verified view. Intercept submission on this page.
 const v39=await open(375)
 await v39.click('#start24');await v39.fill('#label','Adaptive');await v39.fill('#pw',pw);await v39.fill('#again',pw);await v39.click('#new')
 await v39.waitForSelector('#home')
 const dest39='p5'+crypto.randomBytes(32).toString('base64url')
 await v39.evaluate(()=>{
  Object.assign(localStorage,lab28)
  state=async()=>({adaptive:true,net:lab28.network,balance:'1000000000',fee:'500000',nonce:0,height:192,day:1,limit:{},history:[],validators:8})
  api=async(path,data)=>{if(path==='submit')window.sent39=data.Transfer;return {queued:'0'.repeat(64)}}
 })
 await v39.click('#send');await v39.fill('#recipient',dest39);await v39.fill('#amount','1')
 await v39.evaluate(()=>document.querySelector('#maxFee39').closest('details').open=true)
 await v39.fill('#maxFee39','0.001')
 await v39.click('#review');await v39.waitForSelector('#status.bad')
 assert.match(await v39.textContent('#status'),/exceeds your limit/)
 await v39.fill('#maxFee39','0.005')
 await v39.click('#review');await v39.waitForSelector('#confirm')
 assert.match(await v39.textContent('#preview36'),/valid through block 292/)
 await v39.fill('#check',dest39.slice(-6));await v39.fill('#password',pw);await v39.click('#sign')
 await v39.waitForFunction(()=>window.sent39)
 const tx39=await v39.evaluate(()=>window.sent39)
 assert.deepEqual(tx39.window,{Chain:91938236,From:193,Until:292,MaxFee:'500000'})
 const net39=await v39.evaluate(()=>lab28.network)
 const pub39=await crypto.webcrypto.subtle.importKey('raw',Buffer.from(tx39.Ed,'base64'),{name:'ECDSA',namedCurve:'P-256'},true,['verify'])
 assert(await crypto.webcrypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},pub39,Buffer.from(tx39.signature,'hex'),Buffer.from(JSON.stringify(['MSL39',91938236,net39,tx39.from,dest39,'100000000',0,'500000',193,292,'500000']))))
 console.log('PASS adaptive fee preview, expiry and P-256 payment signature')
 assert.deepEqual(errors,[])
 console.log('PASS creation, QR scan, two-share recovery, mobile tabs, requests, schedules, merchant QR and offline rejection')
 }catch(e){console.error(e);process.exitCode=1}finally{if(browser)await browser.close();server.close()}
})
