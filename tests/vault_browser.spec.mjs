import { test, expect } from '@playwright/test'

test.beforeEach(async ({ page }) => {
  await page.goto('/vault_host.mjs')
  await page.evaluate(async dir => {
    const wasm = await import('/' + dir + '/zcash_wallet_wasm.js')
    await wasm.default()
    const { VaultStorage, walletCodec } = await import('/vault_storage.mjs')
    const { VaultDevice, hex } = await import('/vault_host.mjs')
    const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
    const codec = walletCodec(key)
    const { NoiseXx } = wasm
    const identities = [0, 1].map(() => crypto.getRandomValues(new Uint8Array(32)))
    const roster = identities.map(id => NoiseXx.static_public_from(id))
    const empty = new Uint8Array()
    const connect = (first = identities[0]) => {
      const a = NoiseXx.initiator(first, empty)
      const b = NoiseXx.responder(identities[1], empty)
      for (const [sender, receiver] of [[a, b], [b, a], [a, b]]) {
        receiver.read_handshake(sender.write_handshake(empty))
      }
      return [a, b]
    }
    const channels = connect()
    const message = (slot, data) => [{ slot, ciphertext: channels[slot].encrypt(data), channel: channels[1 - slot] }]
    const device = async (name, slot) => new VaultDevice(await VaultStorage.open(name, codec), roster, slot, 2)
    const fails = async fn => {
      try { await fn() } catch { return true }
      return false
    }
    window.vault = { wasm, device, message, codec, fails, hex, roster, channels, connect }
  }, process.env.VAULT_WASM_DIR)
})

test('multipart Noise transfer resumes on a fresh channel pinned to the same peer', async ({ page }) => {
  const result = await page.evaluate(async () => {
    const { wasm: { VaultTransfer, UrEncoder, UrDecoder }, roster, channels, connect, fails } = window.vault
    const data = Uint8Array.from({ length: 78000 }, (_, i) => i % 251)
    const session = crypto.getRandomValues(new Uint8Array(16))
    const send = new VaultTransfer(roster[1], session, 1, data)
    const receive = new VaultTransfer(roster[0], session, 1)
    const qr = new UrEncoder(send.send(channels[0], 0), 240)
    const scan = new UrDecoder()
    const parts = Array.from({ length: qr.fragment_count() }, () => qr.next_part())
    for (const part of parts.reverse()) scan.receive(part)
    const partial = receive.receive(channels[1], scan.message())
    const foreign = connect(crypto.getRandomValues(new Uint8Array(32)))
    const wrongPeer = await fails(() => receive.receive(foreign[1], send.send(foreign[0], 1)))
    const [sender, receiver] = connect()
    const altered = new VaultTransfer(roster[1], session, 1, new Uint8Array(data.length))
    const wrongData = await fails(() => receive.receive(receiver, altered.send(sender, 1)))
    const resume = receive.next_index()
    let completed
    for (let i = resume; i < send.next_index(); i++) completed = receive.receive(receiver, send.send(sender, i))
    return [partial == null, wrongPeer, wrongData, resume, completed.length, completed.every((v, i) => v === data[i])]
  })
  expect(result).toEqual([true, true, true, 1, 78000, true])
})

test('Ironwood activation requires both verified files and keeps the old account separate', async ({ page }) => {
  const result = await page.evaluate(async () => {
    const { wasm, device, message, fails } = window.vault
    const { IronwoodVault } = await import('/vault_host.mjs')
    const id = crypto.getRandomValues(new Uint8Array(16))
    const peers = [0, 1].map(i => new wasm.Dkg(2, 2, i, id))
    const broadcasts = new wasm.MessageSet()
    const first = peers.map((peer, i) => {
      const part = peer.part1()
      broadcasts.set(i, part.broadcast())
      return part.secret()
    })
    const second = peers.map((peer, i) => peer.part2(first[i], broadcasts))
    const local = peers.map((peer, i) => {
      const inbox = new wasm.MessageSet()
      inbox.set(1 - i, second[1 - i].outgoing().get(i))
      return peer.part3(second[i].secret(), broadcasts, inbox)
    })
    const secret = wasm.Keyset.generate_zip2005_sk()
    const password = 'device backup fixture'
    const a = new IronwoodVault(wasm, await device('ia', 0), id, false)
    const b = new IronwoodVault(wasm, await device('ib', 1), id, false)
    const { file, fingerprint } = a.create(local[0], secret, password)
    const other = b.create(local[1], secret, password)
    const before = await fails(() => a.active(fingerprint))
    const proof = await b.verify(other.file, password, fingerprint)
    const address = await a.activate(file, password, fingerprint, message(1, proof.confirmation))
    const reopened = new IronwoodVault(wasm, await device('ia', 0), id, false)
    const slot = await reopened.verify(file, password, fingerprint, share => share.slot())
    let tip = 100
    const wallet = {
      matches_vault_account: (account, ufvk, source) =>
        account === 2 && ufvk === proof.descriptor.ufvk && source === 'frost-zip2005',
      get_wallet_summary: () => ({
        chain_tip_height: 100, fully_scanned_height: 100, free() {},
        account_balances: [[2, { orchard_total_balance: 71, ironwood_total_balance: 10, ironwood_balance: 7 }]],
      }),
      get_latest_height: () => tip,
      get_ironwood_activation_height: () => 100,
    }
    const wrongAccount = await fails(() => reopened.attach(wallet, fingerprint, 'old', 1, 1))
    await reopened.attach(wallet, fingerprint, 'new', 1, 2)
    const funds = await reopened.balance(wallet, fingerprint)
    tip--
    const stale = await reopened.balance(wallet, fingerprint)
    return [before, address === proof.descriptor.address, slot, wrongAccount, funds.active,
      funds.recoverableZats.toString(), funds.postQuantumAuthorization, stale.active, stale.recoverableZats]
  })
  expect(result).toEqual([true, true, 0, true, true, '10', false, false, null])
})

test('authenticated batches, concurrent address issuance and device replacement', async ({ page }) => {
  const result = await page.evaluate(async () => {
    const { wasm: { BonsaiVault }, device, message, codec, fails } = window.vault
    const phrase = 'abandon '.repeat(11) + 'about'
    const a = await device('a', 0)
    const b = await device('b', 1)
    const [first, second] = ['a', 'b'].map(p => BonsaiVault.export_batch('test', phrase, p, 0, 0, 2))
    const left = a.propose(BonsaiVault, phrase, 'a', first, message(1, second))
    const right = b.propose(BonsaiVault, phrase, 'b', second, message(0, first))
    const hash = left.policy_hash()
    const confirm = await b.confirmation(right, right.policy_bytes())
    const refused = await fails(() => a.activate(left, left.policy_bytes(), message(1, new Uint8Array(32))))
    const key = await a.activate(left, left.policy_bytes(), message(1, confirm))
    const other = await device('a', 0)
    const stale = await other.storage.read('policy:' + key)
    const address = await a.issue(left)
    const conflict = await fails(() => other.storage.commit({
      extra: { revision: 0, value: true }, ['policy:' + key]: stale,
    }))
    const atomic = !(await other.storage.read('extra')).value
    a.storage.close()
    const reopened = await other.restore(BonsaiVault, key, phrase, 'a', hash)
    const { packet, fingerprint } = await other.handoff(reopened, codec)
    const stopped = await fails(() => other.issue(left))
    const next = await device('replacement', 0)
    const restore = digest => next.acceptHandoff(BonsaiVault, key, phrase, 'a', hash, codec, packet, digest)
    const invalid = await fails(() => restore(new Uint8Array(32)))
    const recovered = await restore(fingerprint)
    const replay = await fails(() => restore(fingerprint))
    const same = right.address(0, hash) === address.address
    return { refused, conflict, atomic, stopped, invalid, replay, same, index: (await next.issue(recovered)).index }
  })
  expect(result).toEqual({ refused: true, conflict: true, atomic: true, stopped: true, invalid: true,
    replay: true, same: true, index: 1 })
})

test('interrupted submission is never automatically replayed or cleared by a later rejection', async ({ page }) => {
  const result = await page.evaluate(async () => {
    const { device, hex, fails } = window.vault
    const sender = await device('journal', 0)
    const txId = '01' + '02'.repeat(31)
    const raw = new Uint8Array([7, 3])
    const rawTxSha256 = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', raw)))
    const receipt = { txId, network: 'testnet', policyHash: 'hash', rawTxLen: 2, rawTxSha256, expiryHeight: 100 }
    const name = 'policy:a'
    const policy = { slot: 0, keys: sender.keys, threshold: 2, hash: receipt.policyHash }
    await sender.storage.commit({
      [name]: { revision: 0, value: policy },
      ['transfer:' + txId]: { revision: 0, value: { name, receipt, status: 'ready', snapshot: 'AA==' } },
    })
    let calls = 0
    const wallet = {
      get_stored_transaction_bytes: () => raw,
      get_latest_height: () => 99,
      bonsai_status: () => 'ready',
      db_to_bytes: () => raw,
      async send_authorized_transactions(bytes) {
        if (hex(bytes.reverse()) !== txId) throw new Error('Wrong txid order')
        if (++calls === 1) throw new Error('Disconnected')
        return { transactions: [{ txId, status: calls === 2 ? 'rejected' : 'submitted' }] }
      },
    }
    const offline = await device('journal', 0)
    offline.storage.commit = async () => { throw new Error('Disk full') }
    const blocked = await fails(() => offline.submit(wallet, txId))
    const before = calls
    const interrupted = await fails(() => sender.submit(wallet, txId))
    sender.storage.close()
    const restored = await device('journal', 0)
    const duplicate = await fails(() => restored.submit(wallet, txId))
    const retry = await restored.submit(wallet, txId, true)
    const settled = await restored.submit(wallet, txId, true)
    return [blocked, before, interrupted, duplicate, retry.status, settled.status, calls]
  })
  expect(result).toEqual([true, 0, true, true, 'unknown', 'submitted', 3])
})
