import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {runInNewContext} from 'node:vm'
import {parseMSL,activity} from './index.mjs'
assert.equal(parseMSL('0.00000001'),1n)
for(const x of ['.1','-2','3.','1.000000001','184467440738']) assert.throws(()=>parseMSL(x))
const data=JSON.parse(readFileSync(0,'utf8'))
const network=JSON.parse(readFileSync('ops12/observer.json')).Network
assert.equal(data.Blocks.length,140)
assert(activity(data,network,data.Payments[0].From).length>0)
assert.throws(()=>activity(data,'wrong',data.Payments[0].From))
const source=readFileSync('wallet5/web/wallet.js','utf8')
const check=runInNewContext('('+source.slice(source.indexOf('function validReview13'),source.indexOf('function contactKey13'))+')')
const s={net:network,height:140,nonce:1,fee:'10',balance:'1000',day:1,limit:{}}
const store={network,pin:'pin',host:'local',second:''}
const draft={...store,s,reviewed:10}
assert(check(draft,s,11,store))
assert(!check(draft,s,120011,store))
for(const k of ['fee','nonce','balance','day','net','limit']) assert(!check(draft,{...s,[k]:null},11,store))
