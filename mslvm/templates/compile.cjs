const fs=require('node:fs'),solc=require('solc')
if(!solc.version().startsWith('0.8.30+')||require('@openzeppelin/contracts/package.json').version!=='5.4.0')throw Error('Use solc 0.8.30 and @openzeppelin/contracts 5.4.0')
const settings={viaIR:true,evmVersion:'cancun',optimizer:{enabled:true,runs:75},outputSelection:{'*':{'*':['abi','evm.bytecode.object','evm.deployedBytecode.object']}}}
const input={language:'Solidity',sources:{'Tokens.sol':{content:fs.readFileSync('Tokens.sol','utf8')}},settings}
const r=JSON.parse(solc.compile(JSON.stringify(input),{import:p=>({contents:fs.readFileSync(require.resolve(p),'utf8')})}))
for(const e of r.errors||[])console.error(e.formattedMessage)
if(!r.contracts)process.exit(1)
const out=[]
for(const name of ['Fungible','Collectible','MultiAsset']){
 const x=r.contracts['Tokens.sol'][name]
 out.push({name,abi:x.abi,code:'0x'+x.evm.bytecode.object,runtime:'0x'+x.evm.deployedBytecode.object})
}
fs.writeFileSync('tokens.json',JSON.stringify(out)+'\n')
