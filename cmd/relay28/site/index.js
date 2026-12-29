const net='da772e68752bafc3dc248fc5dc889a288ab20bc27b2219fbb361e3b715185e3b',pin='485799f1ef4b7d05d3c3ce6d1998401c217ac57cd8b38dbeea7c9f99408c639b'
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms))
const account=/^p5[\w-]{43}$/
export default {async fetch(r,env){
 const u=new URL(r.url),p=u.pathname,now=Date.now(),db=env.DB
 const headers={'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff','referrer-policy':'no-referrer'}
 const origin=r.headers.get('origin')
 if(origin==='https://wallet.msl.invalid'||/^chrome-extension:\/\/[a-p]{32}$/.test(origin||'')){
 headers['access-control-allow-origin']=origin
 headers['access-control-allow-methods']='GET, POST, OPTIONS'
 headers['access-control-allow-headers']='Content-Type'
 }
 const out=(body,status=200)=>new Response(typeof body==='string'?body:JSON.stringify(body),{status,headers})
 const err=(error,n=400)=>out({error},n)
 const sql=(s,...args)=>db.prepare(s).bind(...args)
 try{
 if(r.method==='OPTIONS')return out({})
 if(p==='/'&&r.method==='GET')return new Response(html,{headers:{'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':"default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"}})
 if(p==='/link'&&r.method==='POST'){
 if(!env.MSL_LINK||r.headers.get('Authorization')!=='Bearer '+env.MSL_LINK)return err('Unauthorized',401)
 const x=await r.json(),writes=[]
 if(x.pulse&&x.pulse.network===net&&x.pulse.pin===pin){
 writes.push(sql('INSERT OR REPLACE INTO pulse(id,ts,data) VALUES(1,?,?)',now,JSON.stringify(x.pulse)))
 writes.push(sql('DELETE FROM jobs WHERE ts<?',now-60000))
 if(x.pulse.height%60===0)writes.push(sql('DELETE FROM limits WHERE ts<?',now-86400000))
 }
 for(const j of x.results||[])writes.push(sql('UPDATE jobs SET response=? WHERE id=? AND response IS NULL',JSON.stringify(j),j.id))
 if(writes.length)await db.batch(writes)
 return out((await sql('SELECT id,req FROM jobs WHERE response IS NULL AND ts>? ORDER BY ts LIMIT 8',now-20000).all()).results)
 }
 const state=await sql('SELECT * FROM pulse WHERE id=?',1).first()
 const live=!!state&&now-state.ts<60000
 if(p==='/status'&&r.method==='GET')return out({...JSON.parse(state?.data||'{}'),network:net,pin,live,updated:state?.ts||0})
 if(!live)return err('Testnet relay offline',503)
 const id=u.searchParams.get('id')||''
 let job
 if(r.method==='GET'&&['/v6/proof','/v5/account'].includes(p)&&account.test(id))job={path:p,id}
 if(r.method==='GET'&&p==='/v22/risk'&&account.test(id)&&account.test(u.searchParams.get('to')))job={path:p,id,to:u.searchParams.get('to')}
 if(r.method==='GET'&&p==='/v22/resolve'&&/^([a-z][a-z0-9_]{3,23}@msl|[0-9]{9})$/.test(id))job={path:p,id}
 if(r.method==='POST'&&['/v5/submit','/claim'].includes(p)){
 if(!r.headers.get('content-type')?.startsWith('application/json')||Number(r.headers.get('content-length')||1e6)>24000)return err('Invalid request')
 const body=await r.text()
 if(body.length>24000)return err('Too large',413)
 const data=JSON.parse(body)
 if(p==='/claim'){
 if(!account.test(data.address)||typeof data.address!=='string')return err('Invalid address')
 job={path:p,id:data.address}
 }else{
 if(!data.Transfer||!account.test(data.Transfer.from)||!data.Transfer.signature||Object.keys(data).some(k=>!['Transfer','P2P','CoKey','CoSig','Release','Enroll','Bind'].includes(k)))return err('Signed payments only')
 job={path:p,body}
 }
 }
 if(!job)return err('Unsupported request',404)
 const client=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(env.MSL_LINK+'|'+(r.headers.get('cf-connecting-ip')||'local'))))).slice(0,16).join('-')
 const limited=async(key,max,ms)=>{
 const v=await sql('INSERT INTO limits(key,ts,count) VALUES(?,?,1) ON CONFLICT(key) DO UPDATE SET count=CASE WHEN ts<=? THEN 1 ELSE count+1 END,ts=CASE WHEN ts<=? THEN excluded.ts ELSE ts END RETURNING count',key,now,now-ms,now-ms).first()
 return v.count>max
 }
 if(await limited(client,30,60000)||await limited('global',90,60000))return err('Slow down',429)
 if(p==='/claim'){if(await limited('claim'+client,3,86400000))return err('Daily request limit',429);job.client=client}
 const key=crypto.randomUUID()
 await sql('INSERT INTO jobs(id,ts,client,req) VALUES(?,?,?,?)',key,now,client,JSON.stringify(job)).run()
 for(let i=0;i<26;i++){
 await sleep(575)
 const result=await sql('SELECT response FROM jobs WHERE id=?',key).first()
 if(result?.response){const j=JSON.parse(result.response);return out(j.body,j.status)}
 }
 return err('Check history before retrying',504)
 }catch(e){return err('Request unavailable',503)}
}}
const html=`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>MSL · Testnet Explorer</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#080f1d;color:#f4f7ff;font:15px/1.5 system-ui,sans-serif}main{width:min(1100px,92%);margin:auto;padding:24px 0 54px}header,nav,.line,.stats,.row{display:flex;gap:14px;align-items:center;flex-wrap:wrap}header,.line,.row{justify-content:space-between}header{padding-bottom:22px;border-bottom:1px solid #233048}b{font-size:20px;letter-spacing:-.6px}small,label,p,time{color:#aabbd6}small{font-size:12px}a{color:#82edd0;text-decoration:none}header a{font-weight:650}em{font:700 10px system-ui;letter-spacing:1px;border-radius:7px;color:#96f7d6;background:#163d40;padding:6px 9px}svg{width:37px;height:37px;vertical-align:middle;margin-right:8px;border-radius:10px;background:#4566fd}h1{font-size:clamp(32px,5vw,56px);letter-spacing:-.05em;line-height:1.1;margin:20px 0 12px}h2{font-size:21px;letter-spacing:-.6px;margin:0 0 15px}.hero{padding:35px 0 22px;background:radial-gradient(ellipse at 25% 50%,#15377955,transparent 65%)}input,button{border:1px solid #334561;background:#0a1425;color:inherit;border-radius:12px;padding:15px;font:inherit;min-width:0}input{flex:1}button{background:#385bf1;border:0;font-weight:650;cursor:pointer}button:disabled{opacity:.45}form{display:flex;gap:8px;margin:18px 0 0}section,.stats{border:1px solid #253857;background:#101c30;border-radius:20px;padding:22px}section{margin-top:16px}.stats div{flex:1;min-width:125px}.stats b{display:block;font-size:25px}.cols{display:grid;grid-template-columns:1.2fr 1fr;gap:16px}.cols>*{min-width:0}.row{border-top:1px solid #2a3950;padding:12px 0;font-variant-numeric:tabular-nums}.row b{font-size:15px;color:#8fe9d4}.row span{color:#aabbd6;font-size:13px}#chart{height:76px;display:flex;align-items:end;gap:4px;margin-bottom:18px}#chart div{flex:1;background:linear-gradient(#70e4da,#3452ca);border-radius:4px 4px 1px 1px}#faucet{background:radial-gradient(ellipse at top right,#2646a0,transparent 70%),#122345}#faucet button{background:#89f4d6;color:#0e2b33}code,pre{display:block;white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.65 monospace;color:#bccef0}pre:empty{display:none}summary{cursor:pointer}#tx .row{cursor:pointer}#tx button{background:transparent;padding:0;text-align:left;color:#8fe9d4;overflow-wrap:anywhere}#signal{font-size:13px;color:#93e7d6}#faucet form{flex-wrap:wrap}#faucet input{width:100%;flex-basis:100%}#faucet button{width:100%}footer{margin-top:24px}details{margin:10px 0} @media(max-width:680px){.cols{display:flex;flex-direction:column-reverse;gap:0}nav{font-size:13px}.stats{gap:12px;padding:16px}.stats b{font-size:20px}section{padding:16px}.hero{padding-top:20px}header{gap:10px}button,input{padding:12px;font-size:14px}}
</style></head><body><main>
<header><b><svg viewBox="0 0 48 48"><path fill="white" d="M5 38V10l10 6 9 10 9-10 10-6v28h-8V25L24 37 13 25v13zM15 8h18l-9 11z"/></svg>MSL Pay　<em>TESTNET</em></b><nav><a href="#faucet">Faucet</a><a href="#tx">Transfers</a><a href="#network">Network</a></nav></header>
<div class="hero"><span id="signal">Checking network…</span><h1>Testnet explorer</h1><p>Track MSL blocks, look up a transfer or fund a test wallet.</p>
<form id="find"><input id="term" aria-label="Search" placeholder="Block, transaction ID or p5 address" required><button>Search</button></form><pre id="result"></pre></div>
<div class="stats"><div><small>Latest block</small><b id="height">—</b></div><div><small>Validators online</small><b id="nodes">—</b></div><div><small>Network fee · MSL</small><b id="fee">—</b></div><div><small>Recent chain TPS</small><b id="tps">—</b></div></div>
<div class="cols"><section><h2>Latest blocks</h2><small>Block time in seconds</small><div id="chart"></div><div id="blocks"></div></section>
<div><section id="faucet"><small>TEST COINS ONLY</small><h2>Get 100 test MSL</h2><p>Copy your public address from Receive in MSL Pay. One claim per wallet and connection every 24 hours. Up to seven claims per day.</p><form id="claim"><input id="recipient" required maxlength="45" autocomplete="off" placeholder="p5… wallet address" aria-label="Public address"><button id="get" disabled>Claim test MSL</button></form><pre id="reply"></pre><p>Five transfers of 20 MSL. Never enter a password or recovery key.</p></section>
<section id="tx"><h2>Recent transfers</h2><small>Indexed test transfers · select an ID for details</small><div id="payments"></div></section></div></div>
<section id="network"><h2>Network details</h2><p id="supply"></p><details><summary>RPC, network ID &amp; validator pin</summary><code id="identity"></code></details><div id="validators"></div></section>
<footer><small>Mythical System Labs · Temporary sandbox · No real currency. Wallet addresses and transactions are public. Search covers indexed blocks and recent transfers.</small></footer>
<script>
const el=id=>document.getElementById(id),put=(id,x)=>el(id).textContent=x,fmt=v=>v==null?'—':(Number(v)/1e8).toLocaleString('en-US',{maximumFractionDigits:8})
let state={},busy=false
function row(container,title,detail,click){
 const div=document.createElement('div'),a=document.createElement(click?'button':'b'),d=document.createElement('span')
 div.className='row';a.textContent=title;d.textContent=detail
 if(click)a.onclick=click
 div.append(a,d);el(container).append(div)
}
function show(x){put('result',x);el('find').scrollIntoView({block:'center'})}
function search(q){
 const t=(state.payments||[]).find(x=>x.ID===q),b=(state.blocks||[]).find(x=>String(x.h)===q)
 if(t)return show('Block '+t.Height+' · '+fmt(t.Amount)+' MSL · Fee '+fmt(t.Fee)+' MSL\\nFrom '+t.From+'\\nTo '+t.To+'\\nID '+t.ID)
 if(b)return show('Block '+b.h+' · '+b.n+' transactions\\n'+b.hash+'\\n'+b.time)
 if(/^p5[\\w-]{43}$/.test(q)){
 show('Checking address…')
 fetch('/v5/account?id='+encodeURIComponent(q)).then(r=>r.json()).then(a=>show(a.error||q+'\\n'+fmt(a.balance)+' MSL · Block '+a.height+'\\n'+(a.history||[]).slice(0,10).map(t=>t.ID).join('\\n'))).catch(()=>show('Address unavailable'))
 }else show('No match in the current index.')
}
el('find').onsubmit=e=>{e.preventDefault();search(el('term').value.trim())}
el('claim').onsubmit=async e=>{
 e.preventDefault();const address=el('recipient').value.trim()
 if(!/^p5[\\w-]{43}$/.test(address))return put('reply','Enter your public p5 address.')
 busy=true;el('get').disabled=true;put('reply','Checking the faucet…')
 try{const r=await fetch('/claim',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({address})}),x=await r.json();put('reply',x.error||x.message||'Check activity before retrying.')}catch{put('reply','Check activity before retrying.')}finally{busy=false;el('get').disabled=!state.live}
}
async function refresh(){
 try{
 const r=await fetch('/status',{cache:'no-store'});if(!r.ok)throw Error()
 state=await r.json()
 const s=state
 put('identity',location.origin+'\\nNetwork  '+s.network+'\\nPin  '+s.pin)
 put('signal',(s.live?'● Online':'○ Offline · last snapshot')+(s.updated?' · '+new Date(s.updated).toLocaleString():''))
 el('get').disabled=busy||!s.live
 if(!s.blocks)return
 put('height','#'+s.height);put('nodes',s.nodes.filter(v=>v.power>0&&v.height>=s.height-1).length+' / 8');put('fee',fmt(s.fee));put('tps',s.tps)
 put('supply','Supply cap '+fmt(s.cap)+' MSL · Liquid balance '+fmt(s.liquid)+' MSL')
 for(const k of ['blocks','chart','payments','validators'])put(k,'')
 for(const b of s.blocks.slice(0,24).reverse()){let d=document.createElement('div');d.style.height=Math.min(100,Math.max(3,b.sec*6))+'%';d.title='#'+b.h+' · '+b.sec+'s';el('chart').append(d)}
 for(const b of s.blocks.slice(0,6))row('blocks','#'+b.h,b.n+' tx · '+new Date(b.time).toLocaleTimeString(),()=>search(String(b.h)))
 for(const t of (s.payments||[]).slice(0,6))row('payments',t.ID.slice(0,12)+'…',fmt(t.Amount)+' MSL',()=>search(t.ID))
 if(!s.payments?.length)put('payments','No recent transfers')
 for(const v of s.nodes)row('validators',v.i===8?'Observer':'Validator '+(v.i+1),v.height?'Block '+v.height+' · '+v.peers+' peers':'Unavailable')
 }catch{put('signal','○ Network unavailable');el('get').disabled=true}
}
refresh();setInterval(refresh,15000)
</script></main></body></html>`
