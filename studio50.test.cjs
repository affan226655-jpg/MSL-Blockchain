// No network access, real wallet or secret material.
const vm=require('node:vm'),assert=require('node:assert/strict'),fs=require('node:fs')
const html=fs.readFileSync('studio50.html','utf8'),body=html.split('<script>')[1].split('</script>')[0]
const nodes=Object.fromEntries([...html.matchAll(/id="(\w+)"/g)].map(a=>[a[1],{value:'',textContent:'',selectedOptions:[{text:'Direct payment'}]}]))
const address='0x'+'a'.repeat(40)
let calls=[],network='0x123',online=true
const mock={on(){},async request({method,params}){
 if(method==='eth_chainId')return network
 if(method==='eth_sendTransaction'){calls.push(params[0]);return '0x'+'b'.repeat(64)}
 return [address]
}}
const response={eth_getBalance:'0x10000000000000000',msl_network:{chain:network,network:'a'.repeat(64),height:191,pay:'0x'+'0'.repeat(37)+'801'},msl_deposit:'p5'+'a'.repeat(43),eth_gasPrice:'0x3b9aca00',eth_estimateGas:'0x24a00',eth_call:'0x',msl_sample:{code:'1234'}}
const fetch=async(_,req)=>({ok:online,json:async()=>({result:response[JSON.parse(req.body).method]})})
vm.runInNewContext(body,{document:{getElementById:id=>nodes[id]},window:{ethereum:mock},fetch})
async function test(){
 await nodes.connect.onclick()
 nodes.mode.value='1';nodes.merchant.value='0x'+'3'.repeat(40);nodes.order.value='0x'+'4'.repeat(64);nodes.amount.value='1.25'
 await nodes.preview.onclick()
 assert.match(nodes.review.textContent,/1.25 MSL/)
 nodes.terms.oninput();assert.equal(nodes.sign.disabled,true)
 await nodes.preview.onclick()
 network='0x124';await nodes.sign.onclick();assert.equal(calls.length,0)
 network='0x123';await nodes.preview.onclick()
 online=false;await nodes.sign.onclick();assert.equal(calls.length,0)
 online=true;await nodes.preview.onclick();await nodes.sign.onclick()
 assert.equal(calls.length,1);assert.equal(calls[0].data.length,124)
 assert.equal(BigInt(calls[0].value),1250000000000000000n)
 assert.equal(nodes.sign.disabled,true)
 nodes.mode.value='5';await nodes.preview.onclick();await nodes.sign.onclick()
 assert.equal(calls[1].data,'0x1234');assert.equal(calls[1].to,undefined)
 console.log('PASS Studio payment, changed terms, wrong network, offline, deploy')
}
test().catch(e=>{console.error(e);process.exitCode=1})
