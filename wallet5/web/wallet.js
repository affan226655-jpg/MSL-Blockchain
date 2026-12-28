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
function note(text='',bad=false){$('status').textContent=text;$('status').className=bad?'bad':''}
function page(id){
 for(const e of document.querySelectorAll('section'))e.hidden=e.id!==id;
 for(const k of ['pw','again','password','restore','backuptext','cpw','reply','answer','check'])$(k).value='';
 if(id!=='confirm')draft=null;
 $('back').hidden=id==='home'||!current;$('accounts').disabled=id==='confirm';note();scrollTo(0,0)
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
 $('accounts').replaceChildren(...list.map(a=>new Option((a.device?'◆ ':'')+a.label+' · '+a.address.slice(-6),a.address)));
 if(!current){page('create');return}
 localStorage.selected=current.address;$('accounts').value=current.address;page('home');$('balance').textContent='—';$('tag').textContent=current.address.slice(0,10)+'…'+current.address.slice(-8);
 $('history').textContent='Sync with a node to see recent transfers.';$('backup').disabled=!!current.device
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
$('hardware').hidden=!native;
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
hook('manage',()=>page('create'));hook('back',render);hook('send',()=>{page('out');loadContacts();$('recipient').value='';$('amount').value='';$('guardian').value=''});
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
 const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),12000);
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
 const c=new AbortController(),timer=setTimeout(()=>c.abort(),12000);
 try{
 const r=await fetch(origin+'/v6/proof?id='+encodeURIComponent(a.address),{signal:c.signal,credentials:'omit',cache:'no-store',redirect:'error'});
 if(!r.ok||Number(r.headers.get('content-length'))>4194304)throw Error('Proof unavailable. Sync again.');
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
 let a=current,s=await state(a);if(a!==current)return;
 $('balance').textContent=format(s.balance);$('tag').textContent='Verified block '+s.height+' · '+s.validators+' validators · '+a.address.slice(-8);
 if(s.limit.Unlock)note('Payment notice active. Re-enter the same transfer at block '+s.limit.Unlock+'.');const el=$('history');el.replaceChildren();
 for(const t of s.history){
 const row=document.createElement('details'),title=document.createElement('summary'),sub=document.createElement('small'),out=t.From===a.address;
 title.textContent=(out?'Sent −':'Received +')+format(t.Amount)+' MSL';
 sub.textContent='Block '+t.Height+' · '+(out?t.To:t.From)+' · Fee '+format(t.Fee)+' · ID '+t.ID;
 row.className='entry';row.append(title,sub);el.append(row)
 }
 if(!s.history.length)el.textContent='No transfers in the latest 1,000 network payments.'
}
hook('refresh',sync);
$('scan').onchange=async()=>{
 try{const file=$('scan').files[0];if(!file||file.size>10000000)throw Error('Choose a QR image under 10 MB.');
 const img=new Image();img.src=URL.createObjectURL(file);await img.decode();URL.revokeObjectURL(img.src);
 const canvas=document.createElement('canvas'),scale=Math.min(1,1200/Math.max(img.width,img.height));canvas.width=img.width*scale;canvas.height=img.height*scale;
 const ctx=canvas.getContext('2d');ctx.drawImage(img,0,0,canvas.width,canvas.height);
 const result=scanMSL(ctx.getImageData(0,0,canvas.width,canvas.height).data,canvas.width,canvas.height);
 if(!result||!/^msl:p5[\w-]{43}$/.test(result.data))throw Error('No MSL wallet QR found.');
 $('recipient').value=result.data.slice(4);note('Verify the recipient before continuing.')
 }catch(e){note(e.message,true)}
};
hook('review',async()=>{
 const a=current,to=value('recipient').trim(),v=parseAmount(value('amount').trim());
 if(!/^p5[\w-]{43}$/.test(to)||to===a.address||v<=0n||url(bin(to.slice(2).replaceAll('-','+').replaceAll('_','/')))!==to.slice(2))throw Error('Check address and amount.');
 const s=await state(a);if(a!==current)throw Error('Account changed.');
 if(v+BigInt(s.fee)>BigInt(s.balance))throw Error('Insufficient balance including network fee.');
 const l=s.limit,used=l.Day===s.day?BigInt(l.Used):0n;
 if(used+v>10000000000n)throw Error('UTC daily limit exceeded.');
 const enroll=value('guardian').trim(),g=l.Guardian||enroll;
 if(enroll&&(l.Guardian||v>=2500000000n||!/^p5[\w-]{43}$/.test(g)||g===a.address))throw Error('Check enrollment. Use a small payment and a separate device.');
 const large=v>=2500000000n,release=large&&l.Unlock;
 if(release&&s.height<release)throw Error('Wait until block '+release);
 page('confirm');draft={reviewed:Date.now(),second:localStorage.second,a,to,v:String(v),s,host:localStorage.host,pin:localStorage.pin,g,enroll,release};
 $('multi').hidden=!g;$('request').value=JSON.stringify(['MSL6/approve',s.net,a.address,to,String(v),s.nonce,s.fee,g]);
 $('sign').textContent=large&&!release?'Sign notice only':'Sign and send';
 $('reviewtext').textContent=[enroll?'Permanent second signer · '+g:large&&!release?'Notice only · no debit yet':'Verified payment',s.history.some(t=>t.To===to)?'Recent recipient':'New recipient · confirm independently','Remaining after payment '+format(BigInt(s.balance)-v-BigInt(s.fee))+' MSL','Send '+format(v)+' MSL','Fee '+format(s.fee)+' MSL','From '+a.address,'To '+to,'Network '+s.net,'Nonce '+s.nonce].join('\n\n');$('passlabel').hidden=!!a.device
});
hook('sign',async()=>{
 const d=draft,{a,to,v,s}=d,pass=value('password');$('password').value='';
 if(value('check')!==to.slice(-6))throw Error('Confirm the address.');
 const fresh=await state(a);
 if(d!==draft||a!==current||!validReview13(d,fresh,Date.now(),localStorage))throw Error('Review expired or account details changed. Review the payment again.');
 const fields=[s.net,a.address,to,v,s.nonce,s.fee],msg=JSON.stringify(fields),extra={};
 if(d.g){const reply=JSON.parse(value('answer'));if(await addressOf(bin(reply.key))!==d.g||!await sub.verify(signAlg,await sub.importKey('raw',bin(reply.key),ec,false,['verify']),bin(reply.sig),utf(value('request'))))throw Error('Wrong approval.');
 extra.CoKey=reply.key;extra.CoSig=hex(bin(reply.sig))}
 if(d.enroll){extra.Enroll=d.enroll;extra.Bind=hex(await sign6(a,pass,JSON.stringify(['MSL6/enroll',...fields,d.g])))}
 if(d.release)extra.Release=hex(await sign6(a,pass,JSON.stringify(['MSL6/release',...fields,d.release])))
 const sig=a.device?bin(await callDevice('sign',a.device,msg)):await sub.sign(signAlg,await openKey(a,pass),utf(msg));
 if(d!==draft||a!==current||!validReview13(d,fresh,Date.now(),localStorage)||localStorage.network!==s.net||localStorage.host!==d.host||localStorage.pin!==d.pin)throw Error('Details changed. Review again.');
 if(!await sub.verify(signAlg,await sub.importKey('raw',bin(a.pub),ec,false,['verify']),sig,utf(msg)))throw Error('Device signature failed.');
 const result=await api('submit',{...extra,Transfer:{from:a.address,to,value:v,nonce:s.nonce,fee:s.fee,Ed:a.pub,signature:hex(sig)}});
 render();note('Queued. Sync to confirm finality. '+result.queued)
});
document.addEventListener('visibilitychange',()=>{if(document.hidden)for(const id of ['password','pw','again'])$(id).value=''});
render();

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
