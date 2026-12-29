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
 p.on('pageerror',e=>errors.push(e.message))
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
 for(const [nav,id] of [['toBiz24','merchant24'],['toScan24','scan24'],['toAct24','activity24'],['toMe24','profile24'],['toHome24','home']]){
 await r.click('#'+nav);await r.waitForSelector('#'+id)
 assert(await r.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),id)
 }
 await r.click('#request24');assert.equal(await r.inputValue('#kind22'),'request')
 await r.click('#back');await r.click('#repeat24');assert.equal(await r.inputValue('#kind22'),'schedule')
 await p.click('#toBiz24')
 const network=crypto.randomBytes(32).toString('hex')
 await p.evaluate(n=>localStorage.network=n,network)
 const o={Status:'open',Asset:'MSL',Amount:'120000000',Received:'0',ID:'counter_0001',Address:'p5'+crypto.randomBytes(32).toString('base64url'),Payer:address,Start:5,Expiry:80}
 await p.fill('#invoice24',JSON.stringify(o));await p.click('#show24');await p.waitForSelector('#checkout24')
 const code=await p.locator('#code24').screenshot()
 await p.click('#toScan24');await p.setInputFiles('#pic24',{name:'checkout.png',mimeType:'image/png',buffer:code})
 await p.waitForSelector('#out');assert.equal(await p.inputValue('#amount'),'1.20000000')
 assert.equal(await p.inputValue('#recipient'),o.Address)
 await p.click('#review');await p.waitForSelector('#status.bad')
 assert.equal(await p.isVisible('#confirm'),false)
 assert.equal(await p.evaluate(()=>getComputedStyle(document.querySelector('#status')).position),'static')
 await p.click('#back');await p.click('#p2p22')
 assert.equal(await p.isVisible('#sign22'),false)
 assert.equal(await p.isVisible('#submit22'),false)
 await p.click('#actionName');await p.click('#actionsList button:text("Freeze account")')
 assert.equal(await p.inputValue('#kind22'),'freeze')
 await p.click('#back');await p.click('#toMe24');await p.click('#wallets24')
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
 assert.deepEqual(errors,[])
 console.log('PASS creation, QR scan, two-share recovery, mobile tabs, requests, schedules, merchant QR and offline rejection')
 }catch(e){console.error(e);process.exitCode=1}finally{if(browser)await browser.close();server.close()}
})
