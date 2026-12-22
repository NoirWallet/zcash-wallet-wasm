import { test, expect } from '@playwright/test'

test.beforeEach(async ({ page }) => {
  await page.goto('/' + process.env.VAULT_WASM_DIR + '/vault_host.mjs')
  await page.evaluate(async dir => {
    const wasm = await import('/' + dir + '/zcash_wallet_wasm.js')
    await wasm.default()
    const { VaultStorage, walletCodec } = await import('/' + dir + '/vault_storage.mjs')
    const { VaultDevice, IronwoodVault, hex } = await import('/' + dir + '/vault_host.mjs')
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
    window.vault = { wasm, IronwoodVault, device, message, codec, fails, hex, roster, channels, connect }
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
    const { wasm, IronwoodVault, device, message, fails } = window.vault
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
    await b.activate(other.file, password, fingerprint, message(0, proof.confirmation))
    await b.attach(wallet, fingerprint, 'new', 1, 2)
    const phrase = 'abandon '.repeat(11) + 'about'
    const batches = ['a', 'b'].map(pass => wasm.BonsaiVault.export_batch('test', phrase, pass, 0, 0, 1))
    const left = reopened.device.propose(wasm.BonsaiVault, phrase, 'a', batches[0], message(1, batches[1]))
    const right = b.device.propose(wasm.BonsaiVault, phrase, 'b', batches[1], message(0, batches[0]))
    const verified = await b.device.confirmation(right, right.policy_bytes())
    await reopened.device.activate(left, left.policy_bytes(), message(1, verified))
    await b.device.activate(right, right.policy_bytes(), message(0, verified))
    const pq = await reopened.device.issue(left)
    const [[fvk, , , rawAddress]] = wasm.Keyset.derive_zip2005(local[0].group_verifying_key(), secret, false, 0)
    const addNote = payment => payment.add_note(rawAddress, 700000n, new Uint8Array(32).fill(2),
      new Uint8Array(32).fill(1), 0, new Uint8Array(1024))
    const preview = left.payment(left.policy_hash()).with_ironwood(fvk, fingerprint)
    const selected = window.vault.hex(addNote(preview))
    preview.free()
    wallet.bonsai_status = () => 'ready'
    wallet.add_mixed_vault_notes = (_, payment) => { addNote(payment); return payment }
    wallet.verify_mixed_vault_payment = () => 4726200
    const spec = {
      inputs: [], nullifiers: [selected], targetHeight: 4726201, pqAddress: pq.address, pqZats: 700000n,
      ironwoodReceiver: new Uint8Array(), ironwoodZats: 0n,
    }
    spec.feeZats = await reopened.quoteMixed(wallet, left, fingerprint, spec)
    spec.pqZats -= spec.feeZats
    const { proposal, request } = await reopened.prepareMixed(wallet, left, fingerprint, spec)
    const refused = await fails(() => b.reviewMixed(wallet, right, fingerprint, spec, request, () => false))
    const session = crypto.getRandomValues(new Uint8Array(16))
    const slots = new Uint8Array([0, 1])
    const coordinator = proposal.coordinator(session, slots, local[0].public_key_package())
    const signers = []
    for (const [vault, policy, backup] of [[reopened, left, file], [b, right, other.file]]) {
      const approved = await vault.reviewMixed(wallet, policy, fingerprint, spec, request, () => true)
      signers.push(await vault.mixedSigner(approved, backup, password, fingerprint, session, slots))
    }
    for (const [i, init] of coordinator.init_all()) coordinator.accept_commitments(signers[i].init(init))
    coordinator.prepare_bound_payload()
    for (const [i, payload] of coordinator.payloads()) {
      signers[i].bound_payload(payload)
      signers[i].approve()
      coordinator.accept_share(signers[i].share())
    }
    const signatures = coordinator.aggregate()
    tip--
    const stale = await reopened.balance(wallet, fingerprint)
    return [refused, signatures.length, before, address === proof.descriptor.address, slot, wrongAccount, funds.active,
      funds.recoverableZats.toString(), funds.postQuantumAuthorization, stale.active, stale.recoverableZats]
  })
  expect(result).toEqual([true, 64, true, true, 0, true, true, '10', false, false, null])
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

test('a device returns a valid PCZT reply only after its signing counter commits', async ({ page }) => {
  const result = await page.evaluate(async () => {
    const { wasm: { BonsaiVault }, device, fails, roster, hex } = window.vault
    const { VaultDevice } = await import('./vault_host.mjs')
    const phrase = 'abandon '.repeat(11) + 'about'
    const batches = ['a', 'b', 'c'].map(p => BonsaiVault.export_batch('test', phrase, p, 0, 0, 2))
    const keys = [...roster, crypto.getRandomValues(new Uint8Array(32))]
    // Synthetic V7 funding transaction from the native two-input vault fixture.
    const txid = '1315781733e57761325ff435681031b4eef2e5a8ea0712375073c703ad8a2343'
    const funding = Uint8Array.from('0700008020a387879230e142c21d48000001000084000001090909090909090909090909090909090909090909090909090909090909090900000000ffffffff0240420f000000000000016fc66b90d580ad9d5d662b69b9bd938547f50ed27c2e4bb214ce267ee131d65740420f000000000000016932461e69fc8f1976e7f41265373cd67132a11438830a6347212931c06206200000000001000003010000'.match(/../g), s => parseInt(s, 16))
    const wallet = {
      bonsai_status: () => 'ready',
      bonsai_vault_funding: () => funding,
      verify_bonsai_vault_payment: () => 4726200,
    }
    const inputs = [0, 1].map(i => ({ txid, addressIndex: i, outputIndex: i }))
    let recipient, unsigned, coordinator
    const replies = []
    for (const [slot, pass] of ['a', 'b'].entries()) {
      const vault = BonsaiVault.from_batches('test', phrase, pass, 2, slot, ...batches)
      const storage = (await device('counter-' + slot, slot)).storage
      const signer = new VaultDevice(storage, keys, slot, 2)
      const usage = 'usage:' + vault.usage_key()
      const previous = btoa(String.fromCharCode(...vault.initial_usage()))
      await storage.commit({
        ['policy:' + vault.usage_key()]: { revision: 0, value: { keys: signer.keys, threshold: 2,
          slot, hash: hex(vault.policy_hash()), issued: 1 } },
        [usage]: { revision: 0, value: previous },
      })
      recipient ??= vault.address(0, vault.policy_hash())
      const rebuild = () => signer.prepare(wallet, vault, inputs, 4726201, { recipient, amountZats: 1500000n, changeIndex: 1 })
      coordinator ??= await rebuild()
      unsigned ??= coordinator.pczt_bytes()
      const sign = async () => signer.sign(wallet, vault, await rebuild(), unsigned, () => true, phrase, pass)
      if (!slot) {
        const commit = storage.commit
        storage.commit = async () => { throw new Error('Disk full') }
        const refused = await fails(sign)
        storage.commit = commit
        if (!refused || (await storage.read(usage)).revision !== 1) return false
      }
      replies.push(await sign())
      const updated = await storage.read(usage)
      if (updated.revision !== 2 || updated.value === previous) return false
    }
    return coordinator.finalize_pczt(...replies).length > unsigned.length
  })
  expect(result).toBe(true)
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
