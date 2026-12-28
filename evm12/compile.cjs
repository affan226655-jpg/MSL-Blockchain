const fs=require('node:fs'),solc=require('solc')
if(!solc.version().startsWith("0.8.30+"))throw Error("solc version")
const input={language:"Solidity", sources:{"Preview.sol":{content:fs.readFileSync("Preview.sol","utf8")}}, settings:{evmVersion:"shanghai",optimizer:{enabled:true,runs:200},outputSelection:{"*":{"*":["evm.bytecode.object","abi"]}}}}
const r=JSON.parse(solc.compile(JSON.stringify(input),{import:p=>({contents:fs.readFileSync(require.resolve(p),'utf8')})}))
if(r.errors?.some(e=>e.severity==='error'))throw Error(JSON.stringify(r.errors))
const c=r.contracts['Preview.sol'].Preview
fs.writeFileSync('preview.json',JSON.stringify({code:c.evm.bytecode.object,abi:c.abi})+'\n')
