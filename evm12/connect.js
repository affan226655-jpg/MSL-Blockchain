const button = document.getElementById('connect')
const statusLine = document.getElementById('status')
let revision = 0
const wallet = window.ethereum
function reset() {
  revision++
  statusLine.textContent = 'Wallet changed. Connect again to check.'
}
for (const event of ['accountsChanged','chainChanged','disconnect']) wallet?.on?.(event, reset)
button.onclick = async () => {
  if (!wallet?.request) {
    statusLine.textContent = 'Open this page in a browser with MetaMask enabled.'
    return
  }
  button.disabled = true
  try {
    const [address] = await wallet.request({method:'eth_requestAccounts'})
    const check = ++revision
    const id = BigInt(await wallet.request({method:'eth_chainId'}))
    if (!/^0x[a-f0-9]{40}$/i.test(address)) throw Error()
    if (check === revision) statusLine.textContent =
      address.slice(0,6)+'…'+address.slice(-4)+' · Chain '+id+
      (id === 91938236n ? ' · ID matches the plan. Network identity unverified.' : ' · Different network.')
  } catch {
    statusLine.textContent = 'Could not read the wallet. No transaction sent.'
  } finally { button.disabled = false }
}
