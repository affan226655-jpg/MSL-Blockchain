const vm=require('node:vm'),assert=require('node:assert/strict')
const calls=[],ui={connect:{},status:{}},events={}
const ethereum={on:(e,f)=>events[e]=f,request:async({method})=>{
 calls.push(method)
 return method==='eth_requestAccounts'?['0x'+'a'.repeat(40)]:'0x57addbc'
}}
vm.runInNewContext(require('node:fs').readFileSync('connect.js','utf8'),{document:{getElementById:id=>ui[id]},window:{ethereum}})
;(async()=>{
 assert.equal(calls.length,0)
 await ui.connect.onclick()
 assert.match(ui.status.textContent,/unverified/)
 assert.deepEqual(calls,['eth_requestAccounts','eth_chainId'])
 events.chainChanged()
 assert.match(ui.status.textContent,/again/)
})()
