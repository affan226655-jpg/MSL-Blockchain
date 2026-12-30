"use strict";
const $=id=>document.getElementById(id), value=id=>$(id).value, utf=s=>new TextEncoder().encode(s), sub=crypto.subtle;
const base=v=>btoa(String.fromCharCode(...new Uint8Array(v))), bin=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0)), url=v=>base(v).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
const ec={name:'ECDSA',namedCurve:'P-256'}, signAlg={name:'ECDSA',hash:'SHA-256'},addressOf=async raw=>'p5'+url(await sub.digest('SHA-256',raw));
const native=!!(window.MSL||window.webkit?.messageHandlers?.msl);
let list=JSON.parse(localStorage.accounts||'[]'), current=list.find(x=>x.address===localStorage.selected)||list[0],draft=null,waiting=null;
function callDevice(op,key,msg=''){
 if(waiting)throw Error('Finish the active device request.');
 return new Promise((resolve,reject)=>{
 waiting={resolve,reject};let data=JSON.stringify({op,key,msg});
 if(window.MSL)window.MSL.request(data);else window.webkit.messageHandlers.msl.postMessage(data)
 })
}
window.deviceResult=(ok,s)=>{const w=waiting;waiting=null;if(w)ok?w.resolve(s):w.reject(Error(s))};
function note(text='',bad=false){
 const el=$('status');el.textContent=text;el.className=bad?'bad':''
 if(bad)el.scrollIntoView({block:'center'})
}
function confirmRecipient(field,to){
 const el=$(field),entered=el.value.trim()
 if(entered===to.slice(-6))return
 el.focus()
 throw Error('Check the full address with the recipient. Enter its last 6 characters exactly, including uppercase and lowercase letters.')
}

let screen24,stream24,session24=0,proof24,checkout24,scanned24
const lab28={host:'https://msl-pay-testnet-28.resilientdot128.chatgpt.site',network:'da772e68752bafc3dc248fc5dc889a288ab20bc27b2219fbb361e3b715185e3b',pin:'485799f1ef4b7d05d3c3ce6d1998401c217ac57cd8b38dbeea7c9f99408c639b',second:''}
let polling28,trackTimer, filter283='all',parent283='home',syncRound=0
function money283(v){return format(v).replace(/0{1,6}$/,'')}
function repeat283(field,s,from,to,v){
 const hit=s.history?.some(t=>t.From===from&&t.To===to&&String(t.Amount)===String(v)&&s.height-t.Height<=60)
 $(field).parentElement.hidden=!hit;$(field).checked=false
 return !!hit
}
function requireRepeat(field,d){
 if(d?.repeat&&!$(field).checked){$(field).focus();throw Error('Recent matching payment. Check Activity before sending again.')}
}
function trackKey(){return 'transfer:'+localStorage.network+':'+current.address}
function tracking283(s){
 const key=trackKey(),b=$('tracking'),info=$('pendingInfo')
 clearTimeout(trackTimer);b.hidden=info.hidden=true
 const pending=JSON.parse(localStorage[key]||'null')
 if(!pending)return
 const hit=s?.history?.find(t=>t.ID===pending.id&&t.From===current.address)
 const slow=Date.now()-pending.time>90000
 b.textContent=hit?'✓ Payment confirmed · Block '+hit.Height+'   ›':slow?'Confirmation unknown · Check Activity   ›':'Payment pending · Checking status…   ›'
 b.classList.toggle('done',!!hit)
 info.textContent=b.textContent.replace('   ›','')+(hit?'':' · Do not resend yet.')+'\nSubmission reference\n'+pending.ref
 b.hidden=info.hidden=false
 if(hit){localStorage.removeItem(key);return}
 if(!slow)trackTimer=setTimeout(()=>{if(current&&key===trackKey()&&localStorage[key])refresh28()},7000)
}
function applyFilter(){
 for(const b of $('filters').children)b.setAttribute('aria-pressed',b.dataset.tab===filter283)
 for(const r of $('history').children)r.hidden=filter283!=='all'&&r.dataset.flow!==filter283
 $('noRows').hidden=filter283==='all'||!$('history').children.length||!!$('history').querySelector('details:not([hidden])')
 $('noRows').textContent=filter283==='in'?'No recent incoming payments.':'No recent outgoing payments.'
}
$('filters').onclick=e=>{if(e.target.dataset.tab){filter283=e.target.dataset.tab;applyFilter()}}
$('tracking').onclick=()=>page('activity24')

if(!localStorage.host&&!localStorage.network&&!localStorage.pin&&(native||location.protocol==='chrome-extension:'))Object.assign(localStorage,lab28)
let sale36,shown36,alertBaseline36,return36='activity24'
function short36(a){return a.slice(0,7)+'…'+a.slice(-6)}
function btn36(el,text,fn){
 const b=document.createElement('button');b.type='button';b.textContent=text;b.onclick=fn;el.append(b);return b
}
function rows36(el,rows){
 el.replaceChildren()
 for(const [name,value] of rows){
 const line=document.createElement('div'),label=document.createElement('span'),data=document.createElement('strong')
 line.className='detail36';label.textContent=name;data.textContent=value;line.append(label,data);el.append(line)
 }
}
function day36(){
 const date=new Date()
 return new Date(date-date.getTimezoneOffset()*60000).toISOString().slice(0,10)
}
function salesKey36(){return 'sales36:'+localStorage.network+':'+current.address}
function salesList36(){return JSON.parse(localStorage.getItem(salesKey36())||'[]')}
function report36(){
 const day=value('day36')||day36(),rows=salesList36().filter(r=>r.day===day)
 const total=money283(rows.reduce((sum,t)=>sum+BigInt(t.amount),0n))+' MSL'
 $('sum36').textContent=rows.length+' recorded · '+(localStorage.hide24==='yes'?'••••':total)
 const el=$('lines36');el.replaceChildren()
 for(const r of rows){
 const row=document.createElement('p')
 row.textContent='Block '+r.height+' · '+money283(r.amount)+' MSL · '+short36(r.id)
 el.append(row)
 }
 return ['MSL Pay · Local test sales',day,current.address,localStorage.network,'Recorded on this device · '+total,...rows.map(r=>['Block '+r.height,money283(r.amount)+' MSL',r.id].join(' · '))].join('\n')
}
function record36(){
 const t=shown36?.transfer
 if(!t||t.To!==current.address||shown36.net!==localStorage.network)throw Error('Open an incoming receipt first.')
 const rows=salesList36()
 if(rows.some(r=>r.id===t.ID))throw Error('Already recorded on this device.')
 rows.push({day:day36(),height:t.Height,id:t.ID,amount:t.Amount})
 localStorage[salesKey36()]=JSON.stringify(rows)
 $('record36').disabled=true;$('record36').textContent='Sale recorded'
 $('day36').value=day36();report36();note('Added to the local report for today.')
}

function reset36(){
 sale36=shown36=alertBaseline36=null
 $('bill36').hidden=true;$('price36').value=$('buyer36').value=''
 $('buyer36').autocomplete='off'
 $('output36').textContent=''
 $('recent36').textContent='Refresh to see verified payments.'
 $('sales36').textContent='Waiting for verified activity'
 $('name36').value=current?.label||''
 $('people36').replaceChildren()
 if(current){$('day36').value=day36();report36();dashboard36(null)}
}
function dashboard36(s){
 const h=s?.history||[],a=current.address,people=$('people36'),recent=$('recent36')
 const names=new Map((localStorage.network?contacts13():[]).map(r=>[r.address,r.name]))
 const seen=new Set()
 people.replaceChildren()
 for(const addr of [...h.filter(t=>t.From===a).map(t=>t.To),...names.keys()]){
 if(seen.has(addr)||!validAddr24(addr)||seen.size>=8)continue
 seen.add(addr)
 const label=names.get(addr)||'…'+addr.slice(-6)
 const b=btn36(people,label,()=>pay36(addr));b.dataset.initial=label.replace('…','').slice(0,2).toUpperCase()
 }
 if(!seen.size)people.textContent='Saved contacts and recent recipients appear here.'
 if(!s)return
 recent.replaceChildren()
 for(const t of h.slice(0,3)){
 const out=t.From===a,addr=out?t.To:t.From
 const b=btn36(recent,(out?'↗  ':'↙  ')+(names.get(addr)||short36(addr)),()=>open36(t,s))
 b.className='row';const amount=document.createElement('strong')
 amount.textContent=localStorage.hide24==='yes'?'••••':(out?'−':'+')+money283(t.Amount)+' MSL';b.append(amount)
 }
 if(!h.length)recent.textContent='No recent payments'
 const credits=h.filter(t=>t.To===a)
 $('sales36').textContent='Recent wallet credits · '+credits.length+'\n'+(localStorage.hide24==='yes'?'••••':money283(credits.reduce((n,t)=>n+BigInt(t.Amount),0n)))+' MSL · Block '+s.height
 if(sale36&&sale36.a===a){
 if(sale36.height==null)sale36.height=s.height
 const hits=credits.filter(t=>t.Height>sale36.height&&t.Amount===sale36.amount)
 const el=$('paid36')
 el.textContent=sale36.height==null?'Created offline. Verify payer and receipt in History.':hits.length?'Matching credits · verify payer and ID before handing over goods.':'No matching credit yet · block '+s.height
 for(const hit of hits)btn36(el,'View receipt · '+short36(hit.From),()=>open36(hit,s))
 }
 if(alertBaseline36!=null&&s.height>alertBaseline36){
 const added=h.filter(t=>t.Height>alertBaseline36)
 if(added.length){
 const message=added.length+' new confirmed payment'+(added.length===1?'':'s')
 $('output36').textContent=message
 if(localStorage.alert36==='on'){
 if(window.MSL?.action)MSL.action('alert','')
 else try{const ctx=new AudioContext(),osc=ctx.createOscillator(),gain=ctx.createGain();gain.gain.value=.09;osc.frequency.value=760;osc.connect(gain).connect(ctx.destination);osc.start();osc.stop(ctx.currentTime+.22);osc.onended=()=>ctx.close()}catch{}
 }
 }
 }
 alertBaseline36=s.height
}
function pay36(addr){
 $('send').click();$('recipient').value=addr;$('amount').focus()
}
function open36(t,s){
 if(!current||s.net!==localStorage.network||![t.To,t.From].includes(current.address))return
 return36=screen24
 const sent=t.From===current.address,amount=money283(t.Amount)+' MSL',direction=sent?'Sent':'Received'
 const rows=[['From',t.From],['To',t.To],['Sender fee',money283(t.Fee)+' MSL'],['Block',t.Height],['Payment ID',t.ID],['Network',s.net],['Receipt generated',new Date().toISOString()]]
 $('record36').hidden=sent
 const recorded=salesList36().some(r=>r.id===t.ID)
 $('record36').disabled=recorded;$('record36').textContent=recorded?'Sale recorded':'Record as today’s sale'
 shown36={transfer:t,net:s.net,other:sent?t.To:t.From,text:['MSL Pay / TESTNET','Confirmed - '+direction+' '+amount,...rows.map(([k,v])=>k+'\n'+v),'Test coins only'].join('\n')}
 $('direction36').textContent=direction+' · Confirmed';$('total36').textContent=amount
 $('again36').textContent=sent?'Pay again':'Send back'
 rows36($('data36'),rows);page('receipt36')
}
function bind36(){
 hook('record36',record36)
 $('day36').onchange=report36
 hook('shareReport36',async()=>{
 const text=report36()
 if(window.MSL?.action&&text.length<=1400)MSL.action('share',text)
 else if(navigator.share)await navigator.share({text})
 else await copy(text)
 })
 hook('all36',()=>page('activity24'))
 hook('book36',()=>{$('send').click();$('addressBook').open=true})
 hook('pick36',()=>{$('addressBook').open=!$('addressBook').open})
 hook('scan36',()=>page('scan24'))
 hook('manage36',()=>page('create'))
 hook('rename36',()=>{
 const name=value('name36').trim()
 if(!name||name.length>26)throw Error('Enter a wallet nickname.')
 current.label=name;localStorage.accounts=JSON.stringify(list);$('accounts').selectedOptions[0].textContent=name+' · '+current.address.slice(-6)
 page('profile24');note('Wallet renamed on this device.')
 })
 function alerts(){$('alert36').textContent='Payment alerts while open · '+(localStorage.alert36==='on'?'On':'Off')}
 alerts();hook('alert36',()=>{
 localStorage.alert36=localStorage.alert36==='on'?'off':'on';alerts()
 if(localStorage.alert36==='on'){window.MSL?.action?.('enable','');note('Sound follows device notification settings. Keep the wallet open.')}
 })
 hook('again36',()=>pay36(shown36.other))
 hook('copy36',()=>copy(shown36.text))
 hook('pdf36',()=>{if(window.MSL?.action)MSL.action('pdf',shown36.text);else window.print()})
 hook('share36',async()=>{
 if(window.MSL?.action)MSL.action('share',shown36.text)
 else if(navigator.share)await navigator.share({text:shown36.text})
 else await copy(shown36.text)
 })
 for(const id of ['price36','buyer36'])$(id).oninput=()=>{sale36=null;$('bill36').hidden=true}
 hook('make36',async()=>{
 const amount=parseAmount(value('price36').trim()),net=localStorage.network,a=current.address
 if(!/^[a-f0-9]{64}$/.test(net||''))throw Error('Choose a network in Wallet first.')
 if(amount<=0n||amount>=2500000000n)throw Error('Enter an amount above zero and below 25 MSL.')
 const expiry=Math.floor(Date.now()/1000)+900
 const sale=sale36={amount:String(amount),a,height:proof24?.height,expiry}
 await MSLqr.toCanvas($('qr36'),['msl36',net,a,amount,expiry].join(':'),{width:480,margin:4})
 if(sale36!==sale||current.address!==a)return
 $('due36').textContent=money283(amount)+' MSL'
 $('caption36').textContent=[value('buyer36').trim(),short36(a),'Scan by '+new Date(expiry*1000).toLocaleTimeString()].filter(Boolean).join(' · ')
 $('paid36').textContent='Check verified History before delivery. This QR is a payment request only.'
 $('bill36').hidden=false;$('bill36').scrollIntoView({block:'center'});refresh28()
 })
 hook('check36',async()=>{await sync()})
}

function page(id){
 if($("result58"))$("result58").textContent=""
 if(['profile24','merchant24','wallet36','home','activity24','scan24'].includes(screen24))parent283=['profile24','wallet36','merchant24'].includes(screen24)?screen24:'home'
 stop24();screen24=id
 if(id==='merchant24')report36()
 if(id==='create')mode283('portable')
 if(['home','wallet36','merchant24'].includes(id))refresh28()
 const home=id==='home',intro=id==='create'&&!current
 $('selector24').hidden=!current||!home
 $('intro24').hidden=!intro;$('form24').hidden=intro
 $('tabs24').hidden=!current||!['home','profile24','wallet36','activity24','scan24'].includes(id)
 for(const [tab,target] of Object.entries({toHome24:'home',toAct24:'activity24',toWallet36:'wallet36',toScan24:'scan24',toMe24:'profile24'}))$(tab).toggleAttribute('aria-current',target===id)
 if(id!=='merchant24'){checkout24=null;$('invoice24').value='';$('checkout24').hidden=true}
 if(id!=='confirm'&&id!=='out')scanned24=null
 $('watchResult24').textContent='No wallet selected'
 $('stats24').textContent='Waiting for a signed proof'
 $('connected24').textContent=localStorage.host||'Connect a trusted node'
 if(current)$('me24').textContent=current.label+' · '+(current.device?'Device key':'Portable wallet')+'\n'+current.address

 for(const k of ['pin22','again22','secret22','pw22','local22','packet22','confirm22'])$(k).value='';
 for(const e of document.querySelectorAll('section'))e.hidden=e.id!==id;
 for(const k of ['pw','again','password','restore','backuptext','cpw','reply','answer','check'])$(k).value='';
 if(id!=='confirm')draft=null;
 $('back').textContent=parent283==='home'?'← Back to wallet':'← Back';$('back').hidden=id==='home'||!current||!$('tabs24').hidden;$('accounts').disabled=id==='confirm';note();scrollTo(0,0)
}
function hook(id,fn){
 $(id).onclick=async()=>{const b=$(id);b.disabled=true;note();try{await fn()}catch(e){note(e.message,true)}finally{b.disabled=false}}
}
function format(n){let v=BigInt(n);return String(v/100000000n)+'.'+String(v%100000000n).padStart(8,'0')}
function parseAmount(v){if(!/^(0|[1-9]\d{0,9})(\.\d{1,8})?$/.test(v))throw Error('Use a positive amount with up to 8 decimals.');
 let [a,b='']=v.split('.');return BigInt(a)*100000000n+BigInt(b.padEnd(8,'0'))}
async function derive(password,salt){
 const mat=await sub.importKey('raw',utf(password),'PBKDF2',false,['deriveKey']);
 return sub.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:600000},mat,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])
}
async function openKey(a,pw){
 try{
 if(a.v!==1||a.device||!pw||bin(a.pub).length!==65||await addressOf(bin(a.pub))!==a.address)throw Error();
 const k=await derive(pw,bin(a.salt)),bytes=await sub.decrypt({name:'AES-GCM',iv:bin(a.iv),additionalData:utf(a.address)},k,bin(a.box));
 const key=await sub.importKey('pkcs8',bytes,ec,false,['sign']);
 const verify=await sub.importKey('raw',bin(a.pub),ec,false,['verify']),challenge=crypto.getRandomValues(new Uint8Array(32));
 if(!await sub.verify(signAlg,verify,await sub.sign(signAlg,key,challenge),challenge))throw Error();
 return key
 }catch{throw Error('Wrong password or invalid backup.')}
}
function render(){
 $('indexed40').replaceChildren()
 reset36()
 ++syncRound;polling28=null;filter283='all';applyFilter()
 $('activityInfo').textContent=onLab28()?'Checking signed history…':'Tap Refresh to verify this wallet'
 $('balanceLabel').textContent='Checking balance…'
 $('output28').textContent='';proof24=null;$('assetBal24').textContent='—';scanned24=null;
 $('accounts').replaceChildren(...list.map(a=>new Option((a.device?'◆ ':'')+a.label+' · '+a.address.slice(-6),a.address)));
 if(!current){page('create');return}
 localStorage.selected=current.address;$('accounts').value=current.address;page('home');$('balance').textContent='—';$('tag').textContent=current.address.slice(0,10)+'…'+current.address.slice(-8);
 $('history').textContent='Sync with a node to see recent transfers.';$('backup').hidden=!!current.device;$('deviceHint').hidden=!current.device
 $('attest').hidden=!window.MSL||!current.device
 $('accounts').blur();tracking283(null)
}
function save(a){
 if(list.some(x=>x.address===a.address))throw Error('Account already present.');
 if(!/^[a-zA-Z0-9_-]{1,64}$/.test(a.address)||typeof a.label!=='string'||a.label.length>26)throw Error('Invalid backup.');
 const next=[...list,a];localStorage.accounts=JSON.stringify(next);current=a;list=next;render()
}
function nameFor(){return value('label').trim()||'Account '+(list.length+1)}
hook('new',async()=>{
 const pw=value('pw');if(pw.length<12||pw!==value('again'))throw Error('Use 12 or more characters and match both passwords.');
 const label=nameFor(),pair=await sub.generateKey(ec,true,['sign','verify']),pub=await sub.exportKey('raw',pair.publicKey),address=await addressOf(pub);
 const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));
 const box=await sub.encrypt({name:'AES-GCM',iv,additionalData:utf(address)},await derive(pw,salt),await sub.exportKey('pkcs8',pair.privateKey));
 save({v:1,label,address,pub:base(pub),salt:base(salt),iv:base(iv),box:base(box)});note('Account created. Save your encrypted backup.')
});

hook('device',async()=>{
 const key=hex(crypto.getRandomValues(new Uint8Array(16))),pub=await callDevice('new',key);
 if(bin(pub).length!==65)throw Error('Device key unavailable.');
 save({v:1,label:nameFor(),device:key,pub,address:await addressOf(bin(pub))});note('Device key created. No portable backup.')
});
hook('import',async()=>{
 if(value('restore').length>4096)throw Error('Backup too large.');
 const a=await recover(value('restore').trim());await openKey(a,value('pw'));save(a);note('Account recovered. Sync to refresh.')
});
hook('backup',()=>{page('export');$('backuptext').value=JSON.stringify(current)});
async function copy(s){try{await navigator.clipboard.writeText(s);note('Copied.')}catch{note('Select and copy the text manually.');if(!$('backuptext').hidden&&value('backuptext'))$('backuptext').select()}}
for(const id of ['copy','copy2'])hook(id,()=>copy(current.address));hook('copy3',()=>copy(value('backuptext')));
hook('receive',async()=>{page('in');$('address').textContent=current.address;await MSLqr.toCanvas($('qr'),'msl:'+current.address,{margin:4,width:420})});
hook('manage',()=>page('create'));hook('back',()=>window.back24());hook('send',()=>{page('out');$('addressBook').open=false;loadContacts();$('recipient').value='';$('amount').value='';$('guardian').value=''});
$('accounts').onchange=()=>{current=list.find(x=>x.address===value('accounts'));render()};
hook('settings',()=>{page('network');$('second').value=localStorage.second||'';$('pin').value=localStorage.pin||'';$('endpoint').value=localStorage.host||'';$('networkid').value=localStorage.network||''});
hook('connect',async()=>{
 const u=new URL(value('endpoint').trim()),net=value('networkid').trim();
 if((u.protocol!=='https:'&&!(u.protocol==='http:'&&['127.0.0.1','localhost'].includes(u.hostname)&&!native))||u.href!==u.origin+'/'||!(/^[0-9a-f]{64}$/).test(net))throw Error('Enter an HTTPS origin and exact network ID.');
 if(window.chrome?.permissions&&u.protocol==='https:'&&!await chrome.permissions.request({origins:['https://'+u.hostname+'/*']}))throw Error('Node access denied.');
 const pin=value('pin').trim(),other=value('second').trim();
 if(!/^[a-f0-9]{64}$/.test(pin))throw Error('Expected a trusted validator hash.');
 if(other){const v=new URL(other);if(v.origin===u.origin||v.href!==v.origin+'/'||!(v.protocol==='https:'||(!native&&v.protocol==='http:'&&['127.0.0.1','localhost'].includes(v.hostname))))throw Error('Check second API.');
 if(window.chrome?.permissions&&v.protocol==='https:'&&!await chrome.permissions.request({origins:[v.origin+'/*']}))throw Error('Second node permission denied.')}
 localStorage.pin=pin;localStorage.second=other?new URL(other).origin:'';localStorage.host=u.origin;localStorage.network=net;render();if(current)await sync()
});
async function api(path,data){
 const host=localStorage.host;
 if(!host)throw Error('Set a node in Network first.');
 const opts={redirect:'error',credentials:'omit',cache:'no-store'};
 if(data)Object.assign(opts,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
 const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),25000);
 try{
 const r=await fetch(host+'/v5/'+path,{...opts,signal:controller.signal});
 if(!r.ok)throw Error('Node returned '+r.status+'. Sync and check history before retrying.');
 return await r.json()
 }finally{clearTimeout(timer)}
}
let loading;
async function startProof(){
 const go=new Go(),bytes=location.protocol==='file:'?bin(await callDevice('wasm','0'.repeat(32))):await (await fetch('proof.wasm')).arrayBuffer();
 const w=await WebAssembly.instantiate(bytes,go.importObject);go.run(w.instance)
}
async function state(a){
 const {network:net,pin,host,second}=localStorage;
 if(!pin||!net||!host)throw Error('Set trusted fingerprints in Network.');
 if(!window.verifyMSL)await (loading??=startProof());
 const cache='verified:'+net,floor=JSON.parse(localStorage[cache]||'{"height":0}');
 const all=await Promise.all([host,second].filter(Boolean).map(async origin=>{
 const c=new AbortController(),timer=setTimeout(()=>c.abort(),25000);
 try{
 const read=()=>fetch(origin+'/v6/proof?id='+encodeURIComponent(a.address),{signal:c.signal,credentials:'omit',cache:'no-store',redirect:'error'})
 let r
 for(let attempt=0;attempt<2;attempt++){
 try{r=await read();if(![502,503,504].includes(r.status)||attempt)break}
 catch(e){if(c.signal.aborted||attempt)throw Error('Could not reach the wallet service. Check your connection and retry.')}
 await new Promise(resolve=>setTimeout(resolve,1200))
 }
 if(r.status===429)throw Error('Too many sync requests. Wait a minute and retry.')
 if(!r.ok)throw Error('Wallet service unavailable ('+r.status+'). Wait for a verified block and retry.')
 if(Number(r.headers.get('content-length'))>4194304)throw Error('Proof too large.');
 const reader=r.body.getReader(),decoder=new TextDecoder();let raw='',size=0;
 for(;;){const {value,done}=await reader.read();if(done)break;if((size+=value.length)>4194304){c.abort();throw Error('Proof too large.')}raw+=decoder.decode(value,{stream:true})}
 const ok=verifyMSL(raw+decoder.decode(),net,pin,a.address,Math.max(1,floor.height-2));
 if(!ok)throw Error('Proof rejected. Check clock, network and validator pin.');
 return {...JSON.parse(ok),raw}
 }finally{clearTimeout(timer)}
 }));
 all.sort((a,b)=>b.height-a.height);const [s,b]=all,last=JSON.parse(localStorage[cache]||'{"height":0}');
 if(s.height<last.height||s.height===last.height&&s.root!==last.root||b&&(s.height-b.height>2||b.height===s.height&&s.root!==b.root)||localStorage.pin!==pin||localStorage.network!==net||localStorage.host!==host||localStorage.second!==second||!Number.isSafeInteger(s.nonce))throw Error('Node disagreement, rollback or network change.');
 localStorage[cache]=JSON.stringify({height:s.height,root:s.root});return s
}
hook('receipt',async()=>copy((await state(current)).raw));
hook('split',async()=>{$('backuptext').value=(await shares6.split(utf(JSON.stringify(current)),3,2)).map(x=>'MSL6.'+base(x)).join('\n');note('Three shares created. Store each line separately.')});
async function recover(v){if(!v.startsWith('MSL6.'))return JSON.parse(v);const items=v.split(/\s+/);if(items.length!==2)throw Error('Paste exactly two shares.');return JSON.parse(new TextDecoder().decode(await shares6.combine(items.map(x=>bin(x.slice(5))))))}
$('attest').hidden=!window.MSL;
hook('attest',async()=>{if(!current.device)throw Error('Choose an Android device account.');await copy(await callDevice('evidence',current.device))});
async function sync(){
 let a=current,round=syncRound,s=await state(a);if(a!==current||round!==syncRound)return;
 if(proof24&&s.net===proof24.net&&s.height<proof24.height)return
 if(proof24&&s.history?.[0]?.ID&&s.history[0].ID!==proof24.history?.[0]?.ID){
 $('output28').textContent=(s.history[0].To===a.address?'Received ':'Sent ')+format(s.history[0].Amount)+' MSL · Block '+s.history[0].Height
 $('output28').className='confirmed28'
 }
 tracking283(s);dashboard36(s)
 $('activityInfo').textContent='Verified block '+s.height+' · '+a.label
 proof24=s;$('balanceLabel').textContent='Available balance';paint24();$('tag').textContent='Verified block '+s.height+' · '+s.validators+' validators · '+a.address.slice(-8);
 if(s.person?.Frozen)note('Wallet frozen. Review the recovery status under Direct payments.',true);else if(s.limit.Unlock)note('Payment notice active. Re-enter the same transfer at block '+s.limit.Unlock+'.');const el=$('history'),expanded=new Set(Array.from(el.querySelectorAll('details[open]'),x=>x.dataset.id));el.replaceChildren();
 for(const t of s.history||[]){
 const row=document.createElement('details'),title=document.createElement('summary'),sub=document.createElement('small'),out=t.From===a.address;
 const other=out?t.To:t.From
 row.dataset.flow=out?'out':'in';row.dataset.id=t.ID;row.open=expanded.has(t.ID)
 const label=document.createElement('span'),amount=document.createElement('b'),meta=document.createElement('span')
 label.textContent=out?'↗  Sent':'↙  Received'
 amount.textContent=(out?'−':'+')+money283(t.Amount)+' MSL'
 meta.textContent=other.slice(0,7)+'…'+other.slice(-6)+'  ·  Block '+t.Height+'  ·  Confirmed'
 title.append(label,amount,meta)
 sub.textContent=(out?'To':'From')+'\n'+other+'\n\n'+(out?'Network fee':'Fee paid by sender')+' · '+money283(t.Fee)+' MSL\n\nPayment ID\n'+t.ID
 row.className='entry';const btn=document.createElement('button')
 btn.textContent='Copy receipt';btn.onclick=()=>copy(JSON.stringify({network:s.net,verifiedAtBlock:s.height,transfer:t}))
 row.append(title,sub,btn);btn36(row,'Open receipt',()=>open36(t,s));el.append(row)
 }
 applyFilter()
 if(!s.history?.length)el.textContent='No transfers in the latest 1,000 network payments.'
}
function delayed282(){
 $('recent36').setAttribute('aria-label','Last verified payments')
 if(!proof24){$('recent36').textContent='Network unavailable. History will refresh automatically.';$('sales36').textContent='Offline · Check History before accepting any payments.'}
 $('activityInfo').textContent=proof24?'Last verified block '+proof24.height:'Offline · Tap Refresh to retry'
 $('balanceLabel').textContent=proof24?'Last verified balance':'Balance unavailable'
 $('tag').textContent=proof24?'Sync delayed · block '+proof24.height+' · auto-retry on Home':'Offline · retrying automatically'
}
hook('refresh',async()=>{const a=current;try{await sync()}catch(e){if(current===a)delayed282();throw e}});
hook('review',async()=>{
 const a=current,raw=value('recipient').trim(),v=parseAmount(value('amount').trim())
 if(/^([a-z][a-z0-9_]{3,23}@msl|[0-9]{9})$/.test(raw)){
 if(scanned24)throw Error('QR recipient changed. Scan again.')
 $('p2p22').click();$('personal22').classList.add('simple36');$('to22').value=raw;$('value22').value=money283(v);$('review22').click();return
 }
 const to=raw;
 if(!/^p5[\w-]{43}$/.test(to)||to===a.address||v<=0n||url(bin(to.slice(2).replaceAll('-','+').replaceAll('_','/')))!==to.slice(2))throw Error('Check address and amount.');
 const s=await state(a);if(a!==current||screen24!=='out')throw Error('Account or page changed.');
 const ceiling39=value('maxFee39').trim()
 if(ceiling39&&parseAmount(ceiling39)<BigInt(s.fee))throw Error('Network fee exceeds your limit. Wait or change the limit before reviewing.')
 if(v+BigInt(s.fee)>BigInt(s.balance))throw Error('Insufficient balance including network fee.');
 if(scanned24&&(Date.now()>=scanned24.expires||s.height<scanned24.start||scanned24.network!==s.net||scanned24.to!==to||scanned24.amount!==String(v)||scanned24.payer!==a.address||s.height>=scanned24.end))throw Error('Checkout expired or changed. Scan again.')
 const l=s.limit,used=l.Day===s.day?BigInt(l.Used):0n;
 if(used+v>10000000000n)throw Error('UTC daily limit exceeded.');
 const enroll=value('guardian').trim(),g=l.Guardian||enroll;
 if(enroll&&(l.Guardian||v>=2500000000n||!/^p5[\w-]{43}$/.test(g)||g===a.address))throw Error('Check enrollment. Use a small payment and a separate device.');
 const large=v>=2500000000n,release=large&&l.Unlock;
 if(release&&s.height<release)throw Error('Wait until block '+release);
 const queued=JSON.parse(localStorage[trackKey()]||'null')
 if(queued&&queued.nonce===s.nonce&&Date.now()-queued.time<90000)throw Error('Payment pending. Check Activity before sending again.')
 page('confirm');draft={repeat:repeat283('repeatSend',s,a.address,to,v),reviewed:Date.now(),second:localStorage.second,a,to,v:String(v),s,host:localStorage.host,pin:localStorage.pin,g,enroll,release};
 const trusted=!g&&!large&&!draft.repeat&&contacts13().some(r=>r.address===to)&&s.history?.some(t=>t.From===a.address&&t.To===to)
 if(s.adaptive&&!large){
  if(!Number.isSafeInteger(s.height)||s.height<1)throw Error('Verify the current block first.')
  draft.window39={Chain:91938236,From:s.height+1,Until:s.height+100,MaxFee:s.fee}
 }
 draft.trusted=!!trusted;$('check').parentElement.hidden=!!trusted
 const name=contacts13().find(r=>r.address===to)?.name
 rows36($('preview36'),[['Recipient',name||'Wallet address'],['Verify address',to],['Amount',money283(v)+' MSL'],[draft.window39?'Fee limit':'Network fee',money283(s.fee)+' MSL'+(draft.window39?' · valid through block '+draft.window39.Until:'')],['Action',large&&!release?'Notice only · no payment yet':enroll?'Permanent second signer · '+enroll:'Send '+money283(v+BigInt(s.fee))+' MSL including fee']])
 $('multi').hidden=!g;$('request').value=JSON.stringify(['MSL6/approve',s.net,a.address,to,String(v),s.nonce,s.fee,g]);
 $('sign').textContent=large&&!release?'Sign notice only':'Sign and send';
 $('reviewtext').textContent=[enroll?'Permanent second signer · '+g:large&&!release?'Notice only · no debit yet':'Verified payment',(s.history||[]).some(t=>t.To===to)?'Recent recipient':'New recipient · confirm independently','Remaining after payment '+format(BigInt(s.balance)-v-BigInt(s.fee))+' MSL','Send '+format(v)+' MSL','Fee '+format(s.fee)+' MSL','From '+a.address,'To '+to,'Network '+s.net,'Nonce '+s.nonce].join('\n\n');if(scanned24)$('reviewtext').textContent='Order '+scanned24.id+' · Verify with merchant\n'+$('reviewtext').textContent;$('passlabel').hidden=!!a.device
});
hook('sign',async()=>{
 const d=draft,{a,to,v,s}=d,pass=value('password');$('password').value='';
 requireRepeat('repeatSend',d);if(!d.trusted)confirmRecipient('check',to);
 const fresh=await state(a);
 if(d!==draft||a!==current||(scanned24&&(Date.now()>=scanned24.expires||fresh.height>=scanned24.end))||!validReview13(d,fresh,Date.now(),localStorage))throw Error('Review expired or account details changed. Review the payment again.');
 const w39=d.window39
 if(w39&&(!fresh.adaptive||fresh.height>=w39.Until))throw Error('Payment expired. Review again.')
 const fields=[s.net,a.address,to,v,s.nonce,s.fee],msg=JSON.stringify(w39?['MSL39',w39.Chain,...fields,w39.From,w39.Until,w39.MaxFee]:fields),extra={};
 if(d.g){const reply=JSON.parse(value('answer'));if(await addressOf(bin(reply.key))!==d.g||!await sub.verify(signAlg,await sub.importKey('raw',bin(reply.key),ec,false,['verify']),bin(reply.sig),utf(value('request'))))throw Error('Wrong approval.');
 extra.CoKey=reply.key;extra.CoSig=hex(bin(reply.sig))}
 if(d.enroll){extra.Enroll=d.enroll;extra.Bind=hex(await sign6(a,pass,JSON.stringify(['MSL6/enroll',...fields,d.g])))}
 if(d.release)extra.Release=hex(await sign6(a,pass,JSON.stringify(['MSL6/release',...fields,d.release])))
 const sig=a.device?bin(await callDevice('sign',a.device,msg)):await sub.sign(signAlg,await openKey(a,pass),utf(msg));
 if(d!==draft||a!==current||(scanned24&&(Date.now()>=scanned24.expires||fresh.height>=scanned24.end))||!validReview13(d,fresh,Date.now(),localStorage)||localStorage.network!==s.net||localStorage.host!==d.host||localStorage.pin!==d.pin)throw Error('Details changed. Review again.');
 if(!await sub.verify(signAlg,await sub.importKey('raw',bin(a.pub),ec,false,['verify']),sig,utf(msg)))throw Error('Device signature failed.');
 const transfer={Ed:a.pub,from:a.address,to,value:v,fee:s.fee,nonce:s.nonce,signature:hex(sig),...(w39?{window:w39}:{})}
 const paymentID=hex(await sub.digest('SHA-256',utf(JSON.stringify(transfer))))
 if(d!==draft||a!==current||s.net!==localStorage.network||d.host!==localStorage.host)throw Error('Review again.')
 const notice=BigInt(v)>=2500000000n&&!d.release,key=trackKey()
 const record={id:paymentID,nonce:s.nonce,ref:'Awaiting response',time:Date.now()}
 if(!notice)localStorage[key]=JSON.stringify(record)
 try{
 const result=await api('submit',{...extra,Transfer:transfer})
 if(!notice&&JSON.parse(localStorage[key]||'null')?.id===paymentID)localStorage[key]=JSON.stringify({...record,ref:result.queued})
 }catch(e){
 if(notice)throw e
 if(a===current&&localStorage.network===s.net){page('home');tracking283(proof24);note('Submission not confirmed. Check Activity before retrying.',true)}
 return
 }
 if(current===a&&localStorage.network===s.net){page('home');tracking283(proof24);if(notice)note('Notice submitted. Check the unlock block before sending.')}
});
document.addEventListener('visibilitychange',()=>{if(document.hidden)for(const id of ['password','pw','again'])$(id).value=''});
bind36();render();

async function sign6(a,pw,msg){return a.device?bin(await callDevice('sign',a.device,msg)):sub.sign(signAlg,await openKey(a,pw),utf(msg))}
let inspected;
hook('approve',()=>{page('cosign');$('req').value='';$('details').textContent='';$('co').disabled=true;inspected=null});
hook('inspect',async()=>{
 const data=JSON.parse(value('req')), [op,net,from,to,v,n,fee,g]=data;
 if(data.length!==8||op!=='MSL6/approve'||net!==localStorage.network||g!==current.address||![from,to].every(x=>/^p5[\w-]{43}$/.test(x))||!/^\d{1,12}$/.test(v))throw Error('Invalid request.');
 const s=await state({address:from});if(s.nonce!==n||s.fee!==fee||s.limit.Guardian&&s.limit.Guardian!==g)throw Error('Stale or mismatched approval.');
 inspected=JSON.stringify(data);$('details').textContent=[s.limit.Guardian?'Co-sign payment':'Permanent enrollment and payment',format(v)+' MSL','Fee '+format(fee),'From '+from,'To '+to,'Network '+net].join('\n');$('co').disabled=false
});
hook('co',async()=>{const msg=inspected,a=current,pw=value('cpw');$('cpw').value='';if(!msg||JSON.stringify(JSON.parse(value('req')))!==msg||JSON.parse(msg)[7]!==a.address)throw Error('Review again.');$('reply').value=JSON.stringify({key:a.pub,sig:base(await sign6(a,pw,msg))})});

function validReview13(d,fresh,now,store){
 const old=d.s
 return now>=d.reviewed&&now-d.reviewed<=120000&&store.network===old.net&&store.pin===d.pin&&store.host===d.host&&store.second===d.second&&
 fresh.net===old.net&&fresh.height>=old.height&&['fee','balance','nonce','day'].every(k=>fresh[k]===old[k])&&JSON.stringify(fresh.limit)===JSON.stringify(old.limit)
}
function contactKey13(){
 if(!localStorage.network||!current)throw Error('Select an account and network first.')
 return 'contacts13:'+localStorage.network+':'+current.address
}
function contacts13(){return JSON.parse(localStorage[contactKey13()]||'[]')}
function loadContacts(){
 $('contactName').value=''
 const select=$('contacts')
 select.replaceChildren(new Option('Enter address manually',''))
 if(!localStorage.network)return
 for(const row of contacts13())select.add(new Option(row.name+' · '+row.address.slice(-8),row.address))
}
$('contacts').onchange=()=>{$('recipient').value=value('contacts')}
hook('forgetContact',()=>{
 const id=value('contacts')
 if(!id)throw Error('Select a contact first.')
 localStorage[contactKey13()]=JSON.stringify(contacts13().filter(row=>row.address!==id))
 loadContacts();$('recipient').value=''
})
hook('saveContact',()=>{
 const name=value('contactName').trim(),address=value('recipient').trim()
 if(!name||!/^p5[\w-]{43}$/.test(address)||url(bin(address.slice(2).replaceAll('-','+').replaceAll('_','/')))!==address.slice(2)||address===current.address)throw Error('Check the recipient address and name.')
 const rows=contacts13()
 if(rows.some(r=>r.name.toLowerCase()===name.toLowerCase()||r.address===address))throw Error('Name or address already saved.')
 if(rows.length>=200)throw Error('Address book full.')
 localStorage[contactKey13()]=JSON.stringify([...rows,{name,address}])
 loadContacts();note('Contact saved locally. Verify the full address before signing.')
})

// Signed P5 packets. All signers reconstruct the exact transfer locally.
{
const ops={
 pay:'Instant transfer. For 25 MSL or more, create a notice first and enter its reference.',
 register:'Choose a public ID like rahul@msl. Registration proves control of the address, not personal identity.',
 request:'Set the expiry. Use your own address for an open request, or specify the payer. Below 25 MSL.',
 invoice:'Scan a request or enter its owner, amount and reference. Check the recipient separately.',
 hold:'Funds remain locked until acceptance and release. The selected time is the automatic return deadline.',
 accept:'Enter the original sender and their hold reference. Only accept a hold you recognize.',
 release:'Enter the recipient, original amount and hold reference. This settles the payment.',
 schedule:'First payment at the chosen time. Each payment is below 25 MSL. A fee change or missed authorization stops the plan.',
 cancel:'Use the reference of your request, scheduled payment or large transfer notice.',
 'india-uae':'Simulation only. Test MSL transfers on-chain. No INR or AED moves.',
 notice:'25–100 MSL requires a guardian and 30 blocks. Above 100 requires all three keys and an hour. From 1,000 MSL the wait is 24 hours.',
 enroll:'All three keys must sign. Use independent devices. Legacy transfers and merchant debits will be disabled on this account.',
 freeze:'Any enrolled factor can freeze this account.',unfreeze:'Two enrolled signatures are required.',
 recover:'Enter the replacement device address. Two existing factors and the new key must sign. Recovery freezes the account for at least 48 hours.',
 abort:'Two existing factors must sign. The account remains frozen.',
 rotate:'Sign with the new key after 48 hours. Withdrawals remain locked for another 24 hours. The account address stays the same.'
}
let draft22
async function pinCheck22(set=false){
 const storage=vault('pin'),pin=value('pin22');$('pin22').value=''
 if(set){
 if(localStorage[storage])throw Error('PIN already set here.')
 if(!/^\d{8,12}$/.test(pin)||pin!==value('again22'))throw Error('Match both PINs using 8 to 12 digits.')
 $('again22').value=''
 const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12))
 const box=await sub.encrypt({name:'AES-GCM',iv,additionalData:utf(storage)},await derive(pin,salt),utf('MSL22'))
 localStorage[storage]=JSON.stringify([base(salt),base(iv),base(box)]);note('Local PIN set.');return
 }
 if(!localStorage[storage])throw Error('Set a separate local payment PIN first.')
 const [salt,iv,box]=JSON.parse(localStorage[storage])
 try{await sub.decrypt({name:'AES-GCM',iv:bin(iv),additionalData:utf(storage)},await derive(pin,bin(salt)),bin(box))}catch{throw Error('Payment PIN rejected.')}
}
hook('setpin22',()=>pinCheck22(true))
const address=x=>/^p5[\w-]{43}$/.test(x),clock=()=>Math.floor(Date.now()/1000)
const id=x=>value(x+'22').trim()
const vault=x=>'p2p22:'+localStorage.network+':'+current.address+':'+x
const allowKey=()=>vault('block')
function reset(){draft22=null;$('summary22').hidden=true;$('approval282').hidden=true;$('pin22').value='';$('again22').value='';$('summary22').textContent='Review before signing.';$('confirm22').value='';$('pw22').value=''}
function fields(){
 const k=id('kind');reset()
 $('scan22').parentElement.hidden=k!=='invoice'
 $('to22').placeholder=k==='register'?'yourname@msl':'MSL ID, wallet number or address'
 $('to22').parentElement.firstChild.textContent=k==='register'?'Choose an MSL ID':k==='request'?'Payer or your address for an open request':'Recipient or ID'
 $('title36').textContent=$('kind22').selectedOptions[0].textContent
 $('actionName').textContent=$('kind22').selectedOptions[0].textContent
 $('chooseAction').open=false
 $('refLabel').textContent=k==='pay'?'Notice reference · only for 25 MSL or more':'Reference number'
 $('help22').textContent=ops[k]
 for(const [f,show] of Object.entries({to:!['freeze','unfreeze','enroll','abort','cancel'].includes(k),value:['pay','notice','request','hold','invoice','release','schedule','india-uae'].includes(k),ref:['pay','hold','release','accept','invoice','cancel'].includes(k),at:['hold','request','schedule'].includes(k),count:k==='schedule',every:k==='schedule',guard:k==='enroll',backup:k==='enroll'}))$(f+'22').parentElement.hidden=!show
}
for(const [i,opt] of Array.from($('kind22').options).entries()){
 const group={0:'Payments',4:'Protection & scheduling',11:'Account security'}[i]
 if(group){const h=document.createElement('small');h.textContent=group;$('actionsList').append(h)}
 const btn=document.createElement('button');btn.textContent=opt.text
 btn.onclick=()=>{$('kind22').value=opt.value;fields();$('actionName').focus()}
 $('actionsList').append(btn)
}
$('kind22').onchange=fields
for(const f of ['owner','to','value','ref','at','every','count','guard','backup','packet'])$(f+'22').oninput=reset
hook('p2p22',()=>{
 for(const x of ['pack36','notes36','owner36'])$(x).open=false
 $('personal22').classList.remove('simple36');page('personal22');$('owner22').value=current.address;$('kind22').value='pay';$('qr22').hidden=true
 for(const f of ['to','value','ref','guard','backup','at','privateId'])$(f+'22').value=''
 $('profile22').replaceChildren();$('block22').checked=localStorage[allowKey()]==='yes';fields()
})
$('block22').onchange=()=>{localStorage[allowKey()]=$('block22').checked?'yes':'no';reset()}
async function notebook(save){
 const key=id('privateId'),pass=value('secret22');$('secret22').value=''
 if(!address(key)||pass.length<12)throw Error('Use a p5 address and at least 12 characters.')
 const label=vault(key),salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12))
 if(save){
 const box=await sub.encrypt({name:'AES-GCM',additionalData:utf(label),iv},await derive(pass,salt),utf(id('local')))
 localStorage[label]=JSON.stringify([base(salt),base(iv),base(box)]);$('local22').value='';note('Encrypted locally.')
 }else{
 const [s,i,b]=JSON.parse(localStorage[label]||'[]')
 $('local22').value=new TextDecoder().decode(await sub.decrypt({name:'AES-GCM',iv:bin(i),additionalData:utf(label)},await derive(pass,bin(s)),bin(b)))
 }
}
hook('migrate22',async()=>{
 const pass=value('secret22'),owner=current,scope=contactKey13(),rows=contacts13()
 $('secret22').value=''
 if(pass.length<12||!rows.length)throw Error('A notebook passphrase and existing contacts are required.')
 const pending=[]
 for(const row of rows){
 const label=vault(row.address)
 if(localStorage[label]||!address(row.address))throw Error('Resolve duplicate or invalid addresses first.')
 const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12))
 const data=await sub.encrypt({name:'AES-GCM',iv,additionalData:utf(label)},await derive(pass,salt),utf(row.name))
 pending.push([label,JSON.stringify([base(salt),base(iv),base(data)])])
 }
 if(current!==owner||scope!==contactKey13()||JSON.stringify(rows)!==JSON.stringify(contacts13()))throw Error('Contacts changed. Try again.')
 for(const [k,v] of pending)localStorage[k]=v
 localStorage.removeItem(scope);loadContacts();note('Legacy contacts moved to encrypted storage.')
})
hook('save22',()=>notebook(true));hook('read22',()=>notebook(false))
async function query(path){
 const r=await fetch(localStorage.host+'/v22/'+path,{credentials:'omit',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(25000)})
 if(!r.ok)throw Error('Network lookup failed. Check account and node.')
 return r.json()
}
hook('refresh22',async()=>{
 const owner=id('owner'),s=await state({address:owner}),p=s.person,el=$('profile22')
 $('qr22').hidden=true;el.replaceChildren()
 el.textContent='Verified block '+s.height+' · '+money283(s.balance)+' MSL\n'+(p?.Name||'MSL ID not set')+' '+(p?.Number||'')+(p?.Frozen?' · FROZEN':'')+(p?.Next?'\nRecovery to '+p.Next+' after '+new Date(p.RecoverAt*1000).toLocaleString():'')+(p?.HoldUntil>clock()?'\nWithdrawals locked until '+new Date(p.HoldUntil*1000).toLocaleString():'')
 for(const [ref,j] of Object.entries(p?.Jobs||{})){
 const row=document.createElement('p')
 row.textContent='#'+ref+' · '+j.Kind+' · '+j.Status+' · '+format(j.Amount)+' MSL · '+j.To+(j.Height?' · block '+j.Height:'')+(j.At?' · '+new Date(j.At*1000).toLocaleString():'')+(j.Until?' · expires '+new Date(j.Until*1000).toLocaleString():'')+(j.Left?' · '+j.Left+' left':'')
 if(j.Kind==='request'){
 const b=document.createElement('button');b.textContent='Show request QR'
 b.onclick=async()=>{await MSLqr.toCanvas($('qr22'),['msl22',s.net,owner,ref,j.Amount,j.Until].join(':'),{width:360,margin:4});$('qr22').hidden=false}
 row.append(b)
 }
 el.append(row)
 }
})
$('scan22').onchange=async()=>{
 try{
 const f=$('scan22').files[0];if(!f||f.size>10000000)throw Error('Choose a smaller image.')
 const im=new Image();im.src=URL.createObjectURL(f);try{await im.decode()}finally{URL.revokeObjectURL(im.src)}
 const cv=document.createElement('canvas'),n=Math.min(1,1000/Math.max(im.width,im.height));cv.width=im.width*n;cv.height=im.height*n
 const ctx=cv.getContext('2d');ctx.drawImage(im,0,0,cv.width,cv.height)
 const parts=scanMSL(ctx.getImageData(0,0,cv.width,cv.height).data,cv.width,cv.height)?.data.split(':')||[]
 const [tag,net,dest,ref,v,end]=parts
 if(parts.length!==6||tag!=='msl22'||net!==localStorage.network||!address(dest)||!/^\d+$/.test(v)||Number(end)<=clock())throw Error('Wrong network or expired request.')
 $('kind22').value='invoice';fields();$('to22').value=dest;$('ref22').value=ref;$('value22').value=format(v);await prepare()
 }catch(e){note(e.message,true)}
}
async function prepare(){
 const k=id('kind'),from=id('owner'),v=$('value22').parentElement.hidden?'0':String(parseAmount(id('value'))),raw=id('to')
 if(!address(from))throw Error('Check the account address.')
 const s=await state({address:from})
 let to=$('to22').parentElement.hidden||k==='register'?from:raw,name=k==='register'?raw:''
 if(!address(to)){if(!/^([a-z][a-z0-9_]{3,23}@msl|[0-9]{9})$/.test(to))throw Error('Enter an MSL ID, wallet number or address.');name=to;to=(await query('resolve?id='+encodeURIComponent(name))).address}
 const num=f=>$(f+'22').parentElement.hidden?0:Number(id(f))
 const parts=['MSL22',s.net,k,from,to,v,s.fee,s.nonce,name,$('ref22').parentElement.hidden?'':id('ref'),k==='enroll'?id('guard'):'',k==='enroll'?id('backup'):'',clock()+900,$('at22').parentElement.hidden?0:Math.floor(Date.parse(id('at'))/1000),num('every')*60,num('count')]
 await review({parts,votes:[]})
}
async function review(packet){
 reset()
 const {parts,votes}=packet
 const [tag,net,k,from,to,v,fee,n,name,ref,g,b,expiry,at,every,count]=parts
 if(parts.length!==16||tag!=='MSL22'||!Object.hasOwn(ops,k)||net!==localStorage.network||![from,to].every(address)||![v,fee].every(x=>typeof x==='string'&&/^\d{1,14}$/.test(x))||![n,expiry,at,every,count].every(x=>Number.isSafeInteger(x)&&x>=0)||expiry<=clock()||![name,ref,g,b].every(x=>typeof x==='string'&&/^[a-zA-Z0-9_@-]{0,45}$/.test(x))||!Array.isArray(votes)||votes.length>3)throw Error('Invalid or expired approval.')
 const s=await state({address:from})
 if(n!==s.nonce||fee!==s.fee)throw Error('Stale fee or nonce. Start a new review.')
 if(name&&k!=='register'||k==='invoice'){
 if(k==='invoice'&&localStorage[allowKey()]==='yes'&&!localStorage[vault(to)])throw Error('Requests from unknown contacts are blocked.')
 const p=(await state({address:to})).person
 if(name&&(!p||![p.Name,p.Number].includes(name)))throw Error('Alias proof mismatch.')
 const j=p?.Jobs?.[ref]
 if(k==='invoice'&&(!j||j.Kind!=='request'||String(j.Amount)!==v||j.Until<=clock()||![from,to].includes(j.To)))throw Error('Unverified, expired or paid request.')
 }
 let risk='',score=-1
 if(['pay','hold','schedule','invoice','india-uae'].includes(k)){
 const r=await query('risk?id='+from+'&to='+to)
 score=r.score
 if(r.score>=90)throw Error('High risk. Payment paused for review.')
 risk='Model estimate · '+(r.score<0?'insufficient history':r.score+'/100')+' · advisory'
 if(score>=25)risk+=' · confirm independently'
 if(score>=50)risk+=' · guardian required'
 if(score>=70)risk+=' · 60 second wallet hold'
 }
 if(k==='india-uae'){
 const gross=BigInt(v)/10000n
 if(BigInt(v)%10000n||gross<10000n||gross>240000n)throw Error('Use 1–24 MSL in 0.0001 steps.')
 risk+='\nSimulation · INR '+Number(gross)/100+' → AED '+Number((gross-(gross+99n)/100n)/25n)/100
 }
 const msg=JSON.stringify(parts)
 for(const x of votes)if(!await sub.verify(signAlg,await sub.importKey('raw',bin(x.Key),ec,false,['verify']),bin(x.Signature),utf(msg)))throw Error('Invalid approval.')
 $('summary22').textContent=[k.toUpperCase(),ops[k],'Network '+net,'Account '+from,'Destination '+to,name&&'ID '+name,format(v)+' MSL · fee '+format(fee)+' MSL',ref&&'Reference '+ref,g&&'Guardian '+g,b&&'Backup '+b,at&&'Time '+new Date(at*1000).toLocaleString(),count&&count+' payment(s) every '+every/60+' min',risk,'Expires '+new Date(expiry*1000).toLocaleString(),votes.length+' signature(s) collected'].filter(Boolean).join('\n')
 $('summary22').hidden=false;$('approval282').hidden=false
 $('pw22').parentElement.hidden=!!current.device
 $('submit22').hidden=!votes.length
 $('summary22').scrollIntoView({block:'start'})
 draft22={repeat:repeat283('repeatPay',k==='pay'?s:{},from,to,v),parts,msg,votes,s,score,a:current,host:localStorage.host,pin:localStorage.pin,reviewed:Date.now()}
}
hook('review22',prepare);hook('load22',()=>review(JSON.parse(id('packet'))));hook('copy22',()=>copy(id('packet')))
async function check(d){
 if(screen24!=='personal22'||!d||d!==draft22||d.a!==current||d.host!==localStorage.host||d.pin!==localStorage.pin||d.parts[1]!==localStorage.network||clock()>=d.parts[12]||Date.now()-d.reviewed>120000)throw Error('Review and confirm the destination again.')
 requireRepeat('repeatPay',d);confirmRecipient('confirm22',d.parts[4])
 const fresh=await state({address:d.parts[3]})
 if(d!==draft22||d.a!==current||fresh.nonce!==d.s.nonce||fresh.fee!==d.s.fee||JSON.stringify(fresh.person)!==JSON.stringify(d.s.person))throw Error('Account state changed. Review again.')
}
hook('sign22',async()=>{
 const d=draft22,pw=value('pw22');$('pw22').value='';await check(d)
 if(BigInt(d.parts[5])>500000000n||d.score>=25)await pinCheck22()
 if(d.votes.length>=3||d.votes.some(x=>x.Key===d.a.pub))throw Error('Already signed or packet full.')
 const sig=await sign6(d.a,pw,d.msg)
 await check(d)
 if(!await sub.verify(signAlg,await sub.importKey('raw',bin(d.a.pub),ec,false,['verify']),sig,utf(d.msg)))throw Error('Signature mismatch.')
 $('submit22').hidden=false;d.votes.push({Key:d.a.pub,Signature:base(sig)});$('packet22').value=JSON.stringify({parts:d.parts,votes:d.votes});note('Signed locally. Share for additional approvals or submit.')
})
hook('submit22',async()=>{
 const d=draft22;await check(d)
 if(d.score>=70&&Date.now()-d.reviewed<60000)throw Error('Wait 60 seconds before submitting.')
 if(d.score>=50&&(!d.s.person?.Guardian||!(await Promise.all(d.votes.map(v=>addressOf(bin(v.Key))))).includes(d.s.person.Guardian)))throw Error('Guardian approval required for elevated risk.')
 const [first,...Votes]=d.votes;if(!first)throw Error('Sign before submitting.')
 const [,,Kind,from,to,value,fee,nonce,Name,Ref,Guardian,Backup,Expiry,At,Every,Count]=d.parts
 const result=await api('submit',{P2P:{Kind,Name,Ref,Guardian,Backup,Expiry,At,Every,Count,Votes},Transfer:{from,to,value,fee,nonce,Ed:first.Key,signature:hex(bin(first.Signature))}})
 reset();$('packet22').value='';note('Queued. Verify the new state before fulfillment. '+result.queued)
})
}

// MSL Pay 24. Public data only in invoices and watch mode.
function paint24(){
 const hidden=localStorage.hide24==='yes'
 const amount=hidden?'••••':proof24?format(proof24.balance).replace(/0{1,6}$/,''):'—'
 $('balance').textContent=$('assetBal24').textContent=amount
 $('mask24').setAttribute('aria-label',hidden?'Show balance':'Hide balance')
}
function stop24(){
 ++session24
 if(stream24)stream24.getTracks().forEach(t=>t.stop())
 stream24=null
 $('video24').srcObject=null;$('video24').hidden=true;$('view24').hidden=false
}
function theme24(){document.documentElement.classList.toggle('light',localStorage.theme24==='light')}
theme24();paint24()
hook('theme24',()=>{localStorage.theme24=localStorage.theme24==='light'?'dark':'light';theme24()})
hook('mask24',()=>{localStorage.hide24=localStorage.hide24==='yes'?'no':'yes';paint24();dashboard36(proof24)})
function mode283(mode){
 const creating=mode==='portable',recovering=mode==='restore'
 for(const btn of $('modes').children){
 btn.hidden=btn.dataset.mode==='device'&&!native
 btn.setAttribute('aria-pressed',btn.dataset.mode===mode)
 btn.onclick=()=>mode283(btn.dataset.mode)
 }
 $('pw').value=$('again').value=$('restore').value=''
 $('label').parentElement.hidden=recovering
 $('again').parentElement.hidden=$('new').hidden=!creating
 $('hardware').hidden=mode!=='device'
 $('restoreBox').hidden=!recovering
 $('pw').parentElement.hidden=mode==='device'
 $('pwText').textContent=recovering?'Original wallet password':'Password · 12+ characters'
}
function form24(restore){
 mode283(restore?'restore':'portable')
 $('intro24').hidden=true;$('form24').hidden=false;$('back').hidden=false
 $('back').textContent=current?'← Back to wallet':'← Back'
 if(restore){$('restore').focus();note('Paste your encrypted backup and enter the original password above.')}
 else $('label').focus()
}
hook('start24',()=>form24(false));hook('restore24',()=>form24(true))
for(const [id,target] of Object.entries({toHome24:'home',toAct24:'activity24',asset24:'activity24',shop36:'merchant24',toMe24:'profile24',toWallet36:'wallet36',toScan24:'scan24',nodes24:'monitor24',watch24:'watcher24'}))hook(id,()=>page(target))
for(const [id,target] of Object.entries({net24:'settings',quick24:'receive',wallets24:'manage'}))hook(id,()=>$(target).onclick())
for(const [id,kind] of Object.entries({request24:'request',bill24:'request',alias24:'register',freeze24:'freeze',enroll24:'enroll',repeat24:'schedule'})){
 hook(id,()=>{ $('p2p22').click();$('kind22').value=kind;$('kind22').onchange()
 $('personal22').classList.add('simple36')
 if(kind==='request'){
 $('to22').value=current.address
 const d=new Date(Date.now()+3600000)
 $('at22').value=new Date(d-d.getTimezoneOffset()*60000).toISOString().slice(0,16)
 } })
}
function validAddr24(x){
 return typeof x==='string'&&/^p5[\w-]{43}$/.test(x)&&url(bin(x.slice(2).replaceAll('-','+').replaceAll('_','/')))===x.slice(2)
}
hook('verify24',async()=>{
 $('stats24').textContent='Checking validator signatures…'
 try{
 const a=current,s=await state(a)
 if(a!==current||screen24!=='monitor24')return
 $('stats24').textContent=['Verified block '+s.height,s.validators+' validators · Epoch '+s.epoch,'Network '+s.net,'Validator pin '+localStorage.pin,'State root '+s.root].join('\n\n')
 }catch(e){$('stats24').textContent='Verification unavailable';throw e}
})
$('addr24').oninput=()=>{$('watchResult24').textContent='No wallet selected'}
hook('lookup24',async()=>{
 const address=value('addr24').trim()
 if(!validAddr24(address))throw Error('Enter a valid p5 wallet address.')
 const s=await state({address})
 if(screen24==='watcher24'&&value('addr24').trim()===address)$('watchResult24').textContent=format(s.balance)+' MSL\nVerified block '+s.height+'\n'+address
})
function checkoutFields24(o){
 if(o.Asset!=='MSL'||o.Status!=='open'||o.Received!=='0'||typeof o.ID!=='string'||!/^([\w-]{8,64}|s21\.[1-9]\d{0,15})$/.test(o.ID)||
 !validAddr24(o.Address)||!validAddr24(o.Payer)||o.Address===o.Payer||typeof o.Amount!=='string'||!/^\d{1,18}$/.test(o.Amount)||BigInt(o.Amount)<=0n||
 !Number.isSafeInteger(o.Start)||o.Start<1||!Number.isSafeInteger(o.Expiry)||o.Expiry<=o.Start||o.Expiry-o.Start>100000)throw Error('Expected an open native MSL checkout with valid terms.')
 if(BigInt(o.Amount)>=2500000000n)throw Error('Mobile checkout supports payments below 25 MSL.')
 if(!/^[a-f0-9]{64}$/.test(localStorage.network||''))throw Error('Connect your MSL network first.')
 return ['msl24',localStorage.network,o.ID,o.Address,o.Payer,o.Amount,o.Start,o.Expiry].join(':')
}
$('invoice24').oninput=()=>{checkout24=null;$('checkout24').hidden=true}
hook('show24',async()=>{
 $('invoice24').oninput()
 const data=value('invoice24').trim()
 if(!data)throw Error('Enter an amount above to create a QR, or paste an invoice here.')
 let o
 try{o=JSON.parse(data);if(!o||typeof o!=='object')throw Error()}catch{throw Error('Incomplete invoice. Paste the full invoice or use the amount field.')}
 const qr=checkoutFields24(o)
 await MSLqr.toCanvas($('code24'),qr,{width:480,margin:4})
 if(data!==value('invoice24').trim()||screen24!=='merchant24')return
 checkout24=o;$('checkout24').hidden=false;$('code24').scrollIntoView({block:'center'})
 $('invoiceInfo24').textContent=[o.ID,format(o.Amount)+' MSL','Receive at '+o.Address,'Expected payer '+o.Payer,'Valid through block '+o.Expiry].join('\n')
 $('paid24').textContent='Confirm settlement with the merchant backend before fulfillment.'
})
hook('track24',async()=>{
 const o=checkout24
 if(!o)return
 $('paid24').textContent='Waiting for verified receipts…'
 try{
 const s=await state({address:o.Address})
 if(o!==checkout24)return
 const rows=(s.history||[]).filter(t=>t.To===o.Address&&t.From===o.Payer&&t.Height>o.Start&&t.Height<=o.Expiry)
 const paid=rows.reduce((sum,t)=>sum+BigInt(t.Amount),0n)
 $('paid24').textContent='Verified block '+s.height+' · '+rows.length+' recent matches\n'+format(paid)+' MSL observed\nLimited history. Check /v23/order for final status.'
 }catch(e){$('paid24').textContent='No proof available';throw e}
})
async function route24(raw){
 stop24()
 if(typeof raw!=='string'||raw.length>500)throw Error('Invalid QR code.')
 const [tag,...f]=raw.split(':')
 if(tag==='msl'&&f.length===1&&validAddr24(f[0])){
 $('send').click();$('recipient').value=f[0];note('Check the recipient before continuing.');return
 }
 if(tag==='msl36'){
 const [net,to,amount,exp]=f
 if(f.length!==4||net!==localStorage.network||!validAddr24(to)||!/^([1-9]\d{0,9})$/.test(amount)||BigInt(amount)>=2500000000n||!/^\d{10}$/.test(exp)||Number(exp)*1000<=Date.now())throw Error('Wrong network, invalid amount or expired QR.')
 $('send').click();$('recipient').value=to;$('amount').value=money283(amount)
 scanned24={id:'Payment QR',network:net,to,payer:current.address,amount,start:0,end:Number.MAX_SAFE_INTEGER,expires:Number(exp)*1000}
 note('Confirm the merchant address and amount.');return
 }
 if(tag==='msl24'&&f.length===7){
 const [network,id,to,payer,amount,start,end]=f
 const o={ID:id,Asset:'MSL',Status:'open',Received:'0',Address:to,Payer:payer,Amount:amount,Start:Number(start),Expiry:Number(end)}
 if(checkoutFields24(o)!==raw||payer!==current.address)throw Error('Check payer and network.')
 $('send').click();scanned24={id,network,to,payer,amount,start:o.Start,end:o.Expiry}
 $('recipient').value=to;$('amount').value=format(amount)
 note('Order '+id+' · Verify this address independently with the merchant.');return
 }
 if(tag==='msl22'&&f.length===5){
 const [network,to,ref,v,end]=f
 if(network!==localStorage.network||!validAddr24(to)||!/^\d{1,18}$/.test(v)||!/^\d{1,18}$/.test(ref)||!/^\d{10}$/.test(end)||Number(end)*1000<=Date.now())throw Error('Invalid or expired request.')
 $('p2p22').click();$('kind22').value='invoice';$('kind22').onchange();$('to22').value=to;$('ref22').value=ref;$('value22').value=format(v);note('Review this request before signing.');return
 }
 throw Error('No supported MSL payment code found.')
}
function decode24(image,w,h){
 if(!w||!h)return null
 const cv=document.createElement('canvas'),scale=Math.min(1,1100/Math.max(w,h))
 cv.width=w*scale;cv.height=h*scale
 const ctx=cv.getContext('2d');ctx.drawImage(image,0,0,cv.width,cv.height)
 return scanMSL(ctx.getImageData(0,0,cv.width,cv.height).data,cv.width,cv.height)?.data
}
$('pic24').onchange=async()=>{
 stop24();const stamp=session24,file=$('pic24').files[0];$('pic24').value=''
 try{
 if(!file||file.size>10000000||!/^image\/(png|jpeg|webp)$/.test(file.type))throw Error('Select a PNG, JPEG or WebP under 10 MB.')
 const img=new Image();img.src=URL.createObjectURL(file)
 try{await img.decode();if(session24===stamp)await route24(decode24(img,img.width,img.height))}finally{URL.revokeObjectURL(img.src)}
 }catch(e){note(e.message,true)}
}
hook('camera24',async()=>{
 stop24();const stamp=session24,v=$('video24')
 if(!navigator.mediaDevices?.getUserMedia)throw Error('Camera unavailable. Select a QR image below.')
 const stream=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:'environment'}},audio:false})
 if(stamp!==session24){stream.getTracks().forEach(t=>t.stop());return}
 stream24=stream;v.srcObject=stream;v.hidden=false;$('view24').hidden=true
 try{
 await v.play()
 for(let i=0;i<180&&stamp===session24;i++){
 const code=decode24(v,v.videoWidth,v.videoHeight)
 if(code){await route24(code);return}
 await new Promise(r=>setTimeout(r,180))
 }
 }finally{if(stamp===session24)stop24()}
})
window.back24=()=>{
 if(screen24==='receipt36'){page(return36);return true}
 if(screen24==='merchant24'){page('home');return true}
 if(screen24==='home'||screen24==='create'&&!$('intro24').hidden)return false
 if(current)page($('tabs24').hidden?parent283:'home');else page('create')
 return true
}
document.addEventListener('visibilitychange',()=>{
 if(!document.hidden)return
 stop24()
 for(const el of document.querySelectorAll('input[type=password]'))el.value=''
 if(['export','cosign','confirm'].includes(screen24))window.back24()
})

function onLab28(){return ['host','network','pin'].every(k=>localStorage[k]===lab28[k])}
async function refresh28(){
 if(!current||!onLab28()||polling28||document.hidden||!['home','wallet36','merchant24','profile24'].includes(screen24))return
 const token=polling28={}
 const a=current
 try{await sync()}catch{if(token===polling28&&a===current&&onLab28())delayed282()}
 finally{if(token===polling28)polling28=null}
}
window.addEventListener('online',refresh28)
setInterval(refresh28,20000)
document.addEventListener('visibilitychange',refresh28)
hook('default28',async()=>{
 Object.assign(localStorage,lab28);render()
})
function translate28(){
 const hi=localStorage.lang28==='hi'
 document.documentElement.lang=hi?'hi':'en'
 $('lang28').textContent=hi?'English':'हिन्दी'
 for(const [key,en,hindi] of [
 ['claim28','Claim 100 MSL','100 MSL लें'],['explore28','Explorer','एक्सप्लोरर'],['send','Send','भेजें'],['receive','Receive','प्राप्त करें'],['request24','Request','अनुरोध'],['repeat24','Schedule','शेड्यूल'],['toHome24','Home','होम'],['toAct24','History','लेनदेन'],['toWallet36','Wallet','वॉलेट'],['toMe24','Profile','प्रोफ़ाइल'],['toScan24','Scan','स्कैन'],['hint28','Use free test coins. No real funds.','सिर्फ़ टेस्ट कॉइन। इनकी असली कीमत नहीं है।']]){
 const b=$(key),text=hi?hindi:en
 if(b.firstElementChild?.tagName.toLowerCase()==='svg')b.lastChild.textContent=text
 else b.textContent=text
 }
}
translate28()
hook('lang28',()=>{localStorage.lang28=localStorage.lang28==='hi'?'en':'hi';translate28()})
async function gateway28(path,data){
 const opt={cache:'no-store',redirect:'error',credentials:'omit',signal:AbortSignal.timeout(25000)}
 if(data)Object.assign(opt,{method:'POST',body:JSON.stringify(data),headers:{'Content-Type':'application/json'}})
 const r=await fetch(lab28.host+path,opt),x=await r.json()
 if(!r.ok)throw Error(x.error||'Testnet unavailable')
 return x
}
hook('claim28',async()=>{
 const a=current
 if(!onLab28())throw Error('Choose the MSL public testnet in Network first.')
 $('output28').textContent='Requesting test coins…'
 try{
 const x=await gateway28('/claim',{address:a.address})
 if(a===current)$('output28').textContent=x.message
 }catch(e){if(a===current)$('output28').textContent=e.message+' · Check Activity before retrying.'}
})
// Untrusted public index. Never feed these results into proof24, receipts or signing.
async function scan40(path){
 if(!onLab28())throw Error('Select the MSL public testnet first.')
 const x=await gateway28('/v1/'+path)
 if(!onLab28()||x.network!==lab28.network||x.pin!==lab28.pin||x.archive||!Number.isSafeInteger(x.indexed_height))throw Error('Wrong explorer network or archive.')
 return x
}
function label40(x){return 'Index · '+x.status+' · Block '+x.indexed_height+' · Not a payment proof'}
hook('update24',async()=>{
 const a=current,box=$('indexed40')
 box.textContent='Checking public index…'
 try{
 const x=await scan40('addresses/'+encodeURIComponent(a.address))
 if(a!==current||x.data.Address!==a.address)return
 box.textContent=label40(x)
 for(const t of x.transactions){
 if(t.From!==a.address&&t.To!==a.address)continue
 const row=document.createElement('p')
 row.textContent='#'+t.Height+' · '+(t.From===a.address?'Sent ':'Received ')+format(t.Amount)+' MSL · '+t.Result
 box.append(row)
 }
 }catch{if(a===current)box.textContent='Index offline. Last wallet proof shown below if available.'}
})
async function explorer28(){
 $('stats28').textContent='Index unavailable'
 $('list28').replaceChildren()
 const s=await scan40('transactions?limit=12')
 $('stats28').textContent=label40(s)
 for(const t of s.data){
 const b=document.createElement('button');b.className='row'
 b.textContent='#'+t.Height+' · '+(t.Amount?format(t.Amount)+' MSL':'Network action')+' · '+t.Hash.slice(0,8)+'…'
 b.onclick=()=>{$('query28').value=t.Hash;$('search28').click()};$('list28').append(b)
 }
}
hook('explore28',()=>{page('explorer28');$('details28').textContent='';return explorer28()})
hook('reload28',explorer28)
hook('search28',async()=>{
 const q=value('query28').trim()
 $('details28').textContent=''
 if(!/^[a-zA-Z0-9_-]{1,64}$/.test(q))throw Error('Enter a block number, hash or address.')
 const x=await scan40('search?q='+encodeURIComponent(q))
 $('details28').textContent=label40(x)+'\n'+Object.entries(x.data).filter(([,v])=>v!=='').map(([k,v])=>k+' · '+(['Balance','Amount','Fee'].includes(k)?format(v)+' MSL':v)).join('\n')
})

// Explicit, read-only query. No seed, signing material or native account is sent.
if($('watch58')){
 const clear58=()=>{$('result58').textContent=''}
 for(const id of ['studio58','owner58','asset58','item58'])$(id).oninput=clear58
 hook('watch58',async()=>{
  clear58()
  const host=new URL(value('studio58')),contract=value('asset58').trim(),owner=value('owner58').trim(),id=value('item58').trim(),net=localStorage.network
  if(!net||host.username||host.password||host.protocol!=='https:'&&!(host.protocol==='http:'&&['127.0.0.1','localhost'].includes(host.hostname)))throw Error('Check the trusted Studio URL and wallet network.')
  if(!/^0x[0-9a-f]{40}$/i.test(owner)||!/^0x[0-9a-f]{40}$/i.test(contract)||!/^\d{1,78}$/.test(id))throw Error('Check EVM addresses and asset ID.')
  const res=await fetch(host.origin+'/assets?'+new URLSearchParams({contract,owner,id}),{credentials:'omit',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(8000)})
  if(!res.ok)throw Error('Token unavailable on this network.')
  const x=await res.json()
  if(net!==x.network||net!==localStorage.network||contract!==value('asset58').trim()||owner!==value('owner58').trim()||id!==value('item58').trim()||host.href!==new URL(value('studio58')).href||x.gas!=='MSL')throw Error('Network or request changed.')
  const d=x.token.Decimals
  if(!Number.isInteger(d)||d<0||d>18||!/^\d{1,78}$/.test(x.balance))throw Error('Invalid balance.')
  const raw=x.balance.padStart(d+1,'0'),amount=d?raw.slice(0,-d)+'.'+raw.slice(-d):raw
  $('result58').textContent=[amount+' '+x.token.Symbol,x.token.Name+' · '+x.token.Standard,'Block '+x.height,contract,...x.warnings].join('\n')
 })
}
