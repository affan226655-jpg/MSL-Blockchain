// Display helpers for JSON returned by msl archive13. Verify before export.
export function parseMSL(text) {
  if(typeof text!=='string'||!/^\d{1,20}(\.\d{1,8})?$/.test(text)) throw RangeError('invalid MSL amount')
  const [whole,part='']=text.split('.')
  const n=BigInt(whole)*100000000n+BigInt(part.padEnd(8,'0'))
  if(n>18446744073709551615n) throw RangeError('amount overflow')
  return n
}
export function activity(archive,network,address) {
  if(!network||archive.Network!==network||!archive.Accounts.some(row=>row.Address===address))throw Error('Unknown network or account')
  return archive.Payments.filter(p=>p.From===address||p.To===address)
}
