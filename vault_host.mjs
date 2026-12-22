// Public material only. The local signing seed and FROST share stay with their device.
function check(ok, reason) {
  if (!ok) throw new Error(reason)
}

export function hex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
}

function unhex(value) {
  check(typeof value === 'string' && /^(?:[a-f0-9]{2})+$/.test(value), 'Invalid vault data')
  return Uint8Array.from(value.match(/../g), b => parseInt(b, 16))
}

function bytes(value) {
  return Uint8Array.from(atob(value), c => c.charCodeAt(0))
}

function encode(value) {
  let text = ''
  for (let i = 0; i < value.length; i += 8192) text += String.fromCharCode(...value.subarray(i, i + 8192))
  return btoa(text)
}

function equal(a, b) {
  return a?.length === b?.length && a.every((v, i) => v === b[i])
}

const digest = async data => new Uint8Array(await crypto.subtle.digest('SHA-256', data))

// The expected keys come from the previously confirmed pairing roster, never the message.
export function receiveFrom(channel, expectedKey, ciphertext) {
  check(channel.is_handshake_finished() && !channel.is_poisoned() &&
    expectedKey.length === 32 && equal(expectedKey, channel.remote_static()), 'Unrecognized vault device')
  return channel.decrypt(ciphertext)
}

export class VaultDevice {
  constructor(storage, roster, ownSlot, threshold) {
    check([2, 3].includes(roster.length) && [2, 3].includes(threshold) && threshold <= roster.length &&
      Number.isInteger(ownSlot) && ownSlot >= 0 && ownSlot < roster.length, 'Invalid vault roster')
    check(roster.every(key => key instanceof Uint8Array && key.length === 32), 'Invalid device identities')
    const keys = roster.map(hex)
    check(new Set(keys).size === roster.length && keys.every(k => k.length === 64), 'Invalid device identities')
    this.keys = Object.freeze(keys)
    this.slot = ownSlot
    this.threshold = threshold
    this.storage = storage
  }

  // Each peer sends a separate Noise message directly to this device.
  collect(local, messages) {
    const ordered = this.keys.map(() => null)
    ordered[this.slot] = local
    for (const { slot, channel, ciphertext } of messages) {
      check(Number.isInteger(slot) && ordered[slot] === null, 'Duplicate or unknown device')
      ordered[slot] = receiveFrom(channel, unhex(this.keys[slot]), ciphertext)
    }
    check(ordered.every(Boolean), 'Missing device')
    return ordered
  }

  propose(BonsaiVault, phrase, passphrase, local, messages) {
    const batches = this.collect(local, messages)
    return BonsaiVault.from_batches('test', phrase, passphrase, this.threshold, this.slot, ...batches)
  }

  extend(previous, phrase, passphrase, local, messages) {
    return previous.updated(phrase, passphrase, ...this.collect(local, messages))
  }

  async confirmation(vault, backup) {
    check(vault.own_slot() === this.slot && vault.threshold() === this.threshold && vault.participants() === this.keys.length &&
      equal(vault.policy_bytes(), backup), 'Vault backup mismatch')
    const data = JSON.stringify(['bonsai-v1', 'test', this.keys, this.threshold, hex(vault.policy_hash())])
    return digest(new TextEncoder().encode(data))
  }

  async activate(vault, backup, confirmations, previous) {
    const expected = await this.confirmation(vault, backup)
    const approvals = this.collect(expected, confirmations)
    check(approvals.every(value => equal(value, expected)), 'Devices confirmed different backups')
    const key = vault.usage_key()
    const name = 'policy:' + key
    const current = await this.storage.read(name)
    const value = {
      keys: this.keys, slot: this.slot, threshold: this.threshold, hash: hex(vault.policy_hash()),
      policy: encode(vault.policy_bytes()), issued: current.value?.issued ?? 0,
    }
    const changes = { [name]: { revision: current.revision, value } }
    if (previous) {
      this.assertActive(previous, current.value)
      check(previous.usage_key() === key && vault.address_count() > previous.address_count(), 'Vault key changed')
      for (let i = 0; i < previous.address_count(); i++) {
        check(equal(vault.commitment(i), previous.commitment(i)), 'Vault receiver changed')
      }
    } else {
      check(!current.value, 'Vault already initialized')
      changes['usage:' + key] = { revision: 0, value: encode(vault.initial_usage()) }
    }
    await this.storage.commit(changes)
    return key
  }

  assertActive(vault, record) {
    check(record && !record.retired && vault.own_slot() === this.slot &&
      record.hash === hex(vault.policy_hash()) && record.slot === this.slot &&
      record.threshold === this.threshold && equal(record.keys, this.keys), 'Vault policy changed')
  }

  // A handoff stops the source before releasing the last counters. The destination
  // must independently obtain the latest transfer digest from the original device.
  async handoff(vault, codec) {
    const key = vault.usage_key()
    const name = 'policy:' + key
    const policy = await this.storage.read(name)
    this.assertActive(vault, policy.value)
    const usage = await this.storage.read('usage:' + key)
    check(usage.value, 'Missing signing history')
    const data = new TextEncoder().encode(JSON.stringify({ policy: policy.value, usage: usage.value }))
    const packet = await codec.seal('bonsai-handoff:' + key, data)
    const fingerprint = await digest(packet)
    await this.storage.commit({
      [name]: { revision: policy.revision, value: { ...policy.value, retired: true, packet: encode(packet) } },
      ['usage:' + key]: usage,
    })
    return { packet, fingerprint }
  }

  async acceptHandoff(BonsaiVault, key, phrase, passphrase, trustedHash, codec, packet, latestDigest) {
    packet = packet.slice()
    check(equal(await digest(packet), latestDigest), 'Unexpected vault checkpoint')
    const data = await codec.open('bonsai-handoff:' + key, packet)
    const { policy, usage } = JSON.parse(new TextDecoder().decode(data))
    const vault = BonsaiVault.restore('test', phrase, passphrase, this.slot, bytes(policy.policy), trustedHash)
    this.assertActive(vault, policy)
    check(vault.usage_key() === key && usage && Number.isInteger(policy.issued) &&
      policy.issued >= 0 && policy.issued <= vault.address_count(), 'Invalid vault checkpoint')
    await this.storage.commit({
      ['policy:' + key]: { revision: 0, value: policy },
      ['usage:' + key]: { revision: 0, value: usage },
    })
    return vault
  }

  async restore(BonsaiVault, key, phrase, passphrase, trustedHash) {
    const { value } = await this.storage.read('policy:' + key)
    check(value && value.hash === hex(trustedHash), 'Unconfirmed vault policy')
    const vault = BonsaiVault.restore('test', phrase, passphrase, this.slot, bytes(value.policy), trustedHash)
    this.assertActive(vault, value)
    check(vault.usage_key() === key && (await this.storage.read('usage:' + key)).value, 'Missing signing history')
    return vault
  }

  async issue(vault) {
    const name = 'policy:' + vault.usage_key()
    const { revision, value } = await this.storage.read(name)
    this.assertActive(vault, value)
    const index = value.issued
    check(Number.isSafeInteger(index) && index >= 0 && index < vault.address_count(), 'More vault keys required')
    await this.storage.commit({ [name]: { revision, value: { ...value, issued: index + 1 } } })
    return { index, address: vault.address(index, unhex(value.hash)) }
  }

  async scan(wallet, vault, accountId) {
    const name = 'policy:' + vault.usage_key()
    const policy = await this.storage.read(name)
    this.assertActive(vault, policy.value)
    const receivers = []
    let height, blockHash
    let issued = policy.value.issued
    let totalZats = 0n
    let spendableZats = 0n
    do {
      const page = await wallet.bonsai_discover_vault(vault, unhex(policy.value.hash), accountId,
        receivers.length, height, blockHash)
      check(page.receivers.length && (height == null || (height === page.height && blockHash === page.blockHash)),
        'Vault scan checkpoint changed')
      height = page.height
      blockHash = page.blockHash
      for (const receiver of page.receivers) {
        check(receiver.index === receivers.length, 'Missing vault receiver')
        if (receiver.history.length) issued = Math.max(issued, receiver.index + 1)
        totalZats += BigInt(receiver.balance.totalBalance)
        spendableZats += BigInt(receiver.balance.spendableBalance)
        receivers.push(receiver)
      }
      if (page.nextReceiverIndex == null) break
      check(page.nextReceiverIndex === receivers.length, 'Invalid vault page')
    } while (receivers.length < vault.address_count())
    check(receivers.length === vault.address_count(), 'Incomplete vault scan')
    if (issued > policy.value.issued) {
      await this.storage.commit({ [name]: { revision: policy.revision, value: { ...policy.value, issued } } })
    }
    return {
      height, blockHash, receivers, totalZats, spendableZats, private: false, multisig: true,
      postQuantumAuthorization: true, recoverableZats: null,
    }
  }

  async funded(wallet, vault, inputs) {
    const { value } = await this.storage.read('policy:' + vault.usage_key())
    this.assertActive(vault, value)
    check(await wallet.bonsai_status() === 'ready', 'Vault payment unavailable')
    const payment = vault.payment(unhex(value.hash))
    try {
      const funding = new Map()
      for (const { txid, outputIndex, addressIndex } of inputs) {
        check(/^[0-9a-f]{64}$/.test(txid) && [outputIndex, addressIndex].every(isIndex), 'Invalid vault input')
        if (!funding.has(txid)) funding.set(txid, await wallet.bonsai_vault_funding(txid))
        payment.add_input(funding.get(txid), outputIndex, addressIndex)
      }
      return payment
    } catch (error) {
      payment.free()
      throw error
    }
  }

  async prepare(wallet, vault, inputs, targetHeight, destination) {
    check(inputs.length > 0, 'Missing vault inputs')
    const payment = await this.funded(wallet, vault, inputs)
    let consumed = false
    try {
      check(isIndex(targetHeight), 'Invalid target height')
      if (destination.replacement) {
        const { replacement, index } = destination
        const record = await this.storage.read('policy:' + replacement.usage_key())
        this.assertActive(replacement, record.value)
        check(isIndex(index) && index < record.value.issued, 'Unconfirmed migration address')
        consumed = true
        return payment.sweep(targetHeight, replacement, unhex(record.value.hash), index)
      }
      const { recipient, amountZats, changeIndex } = destination
      check(typeof amountZats === 'bigint' && amountZats > 0n && amountZats <= 2100000000000000n &&
        (changeIndex == null || isIndex(changeIndex)), 'Invalid payment amount or change index')
      consumed = true
      return payment.prepare(targetHeight, recipient, amountZats, changeIndex)
    } finally {
      if (!consumed) payment.free()
    }
  }

  review(vault, policy, proposal, request) {
    this.assertActive(vault, policy)
    const review = proposal.review(request)
    check(review.network === 'test' && review.policyHash === policy.hash && review.ownSlot === this.slot &&
      review.threshold === this.threshold && review.participants === this.keys.length, 'Unrecognized vault proposal')
    if (review.changeAddress) {
      check(Number.isInteger(review.changeIndex) && review.changeIndex >= 0 &&
        vault.address(review.changeIndex, unhex(policy.hash)) === review.changeAddress, 'Unexpected change address')
      policy.issued = Math.max(policy.issued, review.changeIndex + 1)
    }
    return review
  }

  async sign(wallet, vault, proposal, request, approve, phrase, passphrase) {
    const key = vault.usage_key()
    const policy = await this.storage.read('policy:' + key)
    request = request.slice()
    const reviewed = this.review(vault, policy.value, proposal, request)
    const fee = proposal.fee()
    check(await approve(reviewed) === true, 'Payment not approved')
    await wallet.verify_bonsai_vault_payment(proposal, request)
    return this.signWithStore(key, policy, proposal, request, fee, phrase, passphrase)
  }

  async signWithStore(key, policy, proposal, request, fee, phrase, passphrase) {
    const name = 'usage:' + key
    const { revision, value } = await this.storage.read(name)
    check(value, 'Missing signing history')
    return proposal.sign_pczt_with_store(phrase, passphrase, request, fee, bytes(value), async (id, prior, next) => {
      check(id === key && encode(prior) === value, 'Wrong signing history')
      return this.storage.commit({
        [name]: { revision, value: encode(next) },
        ['policy:' + key]: policy,
      })
    })
  }

  async stage(wallet, vault, accountId, proposal, request, replies) {
    const name = 'policy:' + vault.usage_key()
    const active = await this.storage.read(name)
    const review = this.review(vault, active.value, proposal, request)
    check(replies.length === this.threshold, 'Unexpected vault payment')
    const result = await wallet.store_bonsai_vault_payment(accountId, proposal, request, ...replies)
    return this.record(wallet, name, active, accountId, review, result)
  }

  async record(wallet, name, active, accountId, review, result) {
    const receipt = result instanceof Map ? Object.fromEntries(result) : result
    check(receipt.policyHash === review.policyHash && receipt.expiryHeight === review.expiryHeight, 'Unexpected receipt')
    await verifyStored(wallet, receipt)
    const journal = 'transfer:' + receipt.txId
    // Retain a recovery snapshot with the intent even if the app exits before dispatch.
    const snapshot = encode(await wallet.db_to_bytes())
    await this.storage.commit({
      [name]: active,
      [journal]: { revision: 0, value: { accountId, receipt, snapshot, status: 'ready', name } },
    })
    return receipt.txId
  }

  async transfer(txId) {
    const entry = await this.storage.read('transfer:' + txId)
    const { value } = entry
    check(value?.receipt.txId === txId, 'No stored vault payment')
    const policy = await this.storage.read(value.name)
    check(policy.value?.slot === this.slot && equal(policy.value.keys, this.keys) &&
      policy.value.threshold === this.threshold, 'Wrong vault device')
    return { ...entry, policy }
  }

  async pending(txId) {
    const { value } = await this.transfer(txId)
    return { ...value, snapshot: bytes(value.snapshot) }
  }

  async submit(wallet, txId, retry = false) {
    const name = 'transfer:' + txId
    const { revision, value, policy } = await this.transfer(txId)
    check(!policy.value.retired && policy.value.hash === value.receipt.policyHash, 'Vault policy changed')
    check(value.status === 'ready' || (retry === true && value.status === 'unknown'), 'Check the submission result before retrying')
    await verifyStored(wallet, value.receipt)
    const height = await wallet.get_latest_height()
    check(height < value.receipt.expiryHeight && await wallet.bonsai_status() === 'ready', 'Vault payment is not ready for submission')
    const attempt = { ...value, status: 'unknown' }
    await this.storage.commit({ [name]: { revision, value: attempt }, [value.name]: policy })
    const result = await wallet.send_authorized_transactions(unhex(txId).reverse())
    const [outcome] = result.transactions
    check(outcome?.txId === txId && result.transactions.length === 1, 'Unexpected submission result')
    // A later rejection cannot settle an earlier ambiguous attempt.
    if (outcome.status === 'submitted' || (value.status === 'ready' && outcome.status === 'rejected')) {
      await this.storage.commit({
        [name]: { revision: revision + 1, value: { ...attempt, status: outcome.status, snapshot: encode(await wallet.db_to_bytes()) } },
      })
    }
    return this.pending(txId)
  }
}

function isIndex(value) {
  return Number.isInteger(value) && value >= 0 && value <= 0xffffffff
}

async function verifyStored(wallet, receipt) {
  check(receipt.network === 'testnet' && /^[0-9a-f]{64}$/.test(receipt.txId), 'Invalid vault payment')
  const raw = await wallet.get_stored_transaction_bytes(receipt.txId)
  check(raw?.length === receipt.rawTxLen &&
    hex(new Uint8Array(await crypto.subtle.digest('SHA-256', raw))) === receipt.rawTxSha256, 'Stored transaction changed')
}

const zipSource = 'frost-zip2005'

// A device confirms only the public descriptor. The share never enters a peer message.
export class IronwoodVault {
  #approved = new WeakSet()

  constructor(wasm, device, vaultId, mainnet) {
    check(vaultId instanceof Uint8Array && vaultId.length === 16 && typeof mainnet === 'boolean', 'Invalid vault identity')
    this.wasm = wasm
    this.device = device
    this.id = vaultId.slice()
    this.mainnet = mainnet
    this.name = 'ironwood:' + hex(vaultId)
  }

  create(localDkg, setupSecret, password) {
    const { Keyset, ShareBackup, DeviceBackup } = this.wasm
    const { keys, slot } = this.device
    const group = localDkg.group_verifying_key()
    const [[fvk, , , , fingerprint], qsk] = Keyset.derive_zip2005(group, setupSecret, this.mainnet, 0)
    const key = localDkg.key_package()
    const backup = new DeviceBackup(this.id, slot, this.mainnet, fingerprint)
    let share, record
    try {
      share = new ShareBackup(key, slot, unhex(keys[slot]), this.id, group)
      record = share.to_bytes()
      const file = backup.seal(record, qsk, fvk, localDkg.public_key_package(), password)
      return { file, fingerprint }
    } finally {
      key.fill(0)
      qsk.fill(0)
      record?.fill(0)
      share?.free()
      backup.free()
    }
  }

  // Read back the saved file against the independently confirmed fingerprint.
  async verify(file, password, fingerprint, useShare) {
    const { Keyset, ShareBackup, DeviceBackup } = this.wasm
    const { keys, slot, threshold } = this.device
    const backup = new DeviceBackup(this.id, slot, this.mainnet, fingerprint)
    let share, record, qsk, fvk, publicPackage
    try {
      ;[record, qsk, fvk, publicPackage] = backup.open(file, password, keys.length, threshold)
      const group = fvk.slice(0, 32)
      share = ShareBackup.from_bytes(record, group, slot)
      check(equal(share.device_id(), unhex(keys[slot])), 'Backup belongs to another device')
      const [, ufvk, address, , actual] = Keyset.restore_zip2005(group, fvk, qsk, this.mainnet, 0)
      check(equal(fingerprint, actual) && Keyset.address_is_shielded_only(address), 'Wrong recovery target')
      const descriptor = {
        source: zipSource, id: hex(this.id), mainnet: this.mainnet, keys, threshold,
        fingerprint: hex(actual), fvk: hex(fvk), ufvk, address, group: hex(await digest(publicPackage)),
      }
      const confirmation = await digest(new TextEncoder().encode(JSON.stringify(descriptor)))
      if (useShare) {
        const active = await this.active(actual)
        check(active.confirmation === hex(confirmation), 'Backup does not match active vault')
        return await useShare(share, publicPackage)
      }
      return { descriptor, confirmation }
    } finally {
      record?.fill(0)
      qsk?.fill(0)
      share?.free()
      backup.free()
    }
  }

  async activate(file, password, fingerprint, messages) {
    const { descriptor, confirmation } = await this.verify(file, password, fingerprint)
    const approvals = this.device.collect(confirmation, messages)
    check(approvals.every(value => equal(value, confirmation)), 'Devices confirmed different Ironwood vaults')
    const value = { descriptor, slot: this.device.slot, confirmation: hex(confirmation) }
    await this.device.storage.commit({ [this.name]: { revision: 0, value } })
    return descriptor.address
  }

  async active(fingerprint) {
    const { value } = await this.device.storage.read(this.name)
    const d = value?.descriptor
    check(d?.source === zipSource && d.mainnet === this.mainnet && d.id === hex(this.id) &&
      d.fingerprint === hex(fingerprint) && value.slot === this.device.slot && equal(d.keys, this.device.keys) &&
      d.threshold === this.device.threshold, 'Ironwood vault is not confirmed')
    return value
  }

  async attach(wallet, fingerprint, name, birthdayHeight, existingId) {
    const { descriptor } = await this.active(fingerprint)
    const current = await this.device.storage.read(this.name)
    check(current.value.accountId == null, 'Vault account already attached')
    const id = existingId ?? await wallet.create_account_ufvk_external(name, descriptor.ufvk, birthdayHeight, zipSource)
    check(await wallet.matches_vault_account(id, descriptor.ufvk, zipSource), 'Unexpected vault account')
    const value = { ...current.value, accountId: id }
    await this.device.storage.commit({ [this.name]: { revision: current.revision, value } })
    return id
  }

  async balance(wallet, fingerprint) {
    const { accountId, descriptor } = await this.active(fingerprint)
    check(accountId != null && await wallet.matches_vault_account(accountId, descriptor.ufvk, zipSource), 'Unexpected vault account')
    const summary = await wallet.get_wallet_summary()
    try {
      const balance = summary?.account_balances.find(([id]) => id === accountId)?.[1]
      check(balance, 'Vault scan required')
      const activation = wallet.get_ironwood_activation_height()
      const tip = await wallet.get_latest_height()
      const synced = summary.chain_tip_height === tip && summary.fully_scanned_height === tip
      return {
        private: true, multisig: true, postQuantumAuthorization: false,
        orchardZats: BigInt(balance.orchard_total_balance),
        ironwoodZats: BigInt(balance.ironwood_total_balance),
        recoverableZats: synced ? BigInt(balance.ironwood_total_balance) : null,
        spendableZats: synced ? BigInt(balance.ironwood_balance) : null,
        active: synced && activation != null && tip >= activation,
      }
    } finally {
      summary?.free()
    }
  }

  async reviewMigration(wallet, fingerprint, source, intent, pczt) {
    const { descriptor } = await this.active(fingerprint)
    check((await this.balance(wallet, fingerprint)).active, 'Ironwood is not active or the wallet is behind')
    check(source.keySource !== zipSource && source.ufvk !== descriptor.ufvk &&
      await wallet.matches_vault_account(source.accountId, source.ufvk, source.keySource), 'Unexpected source account')
    const original = this.wasm.Keyset.fvk_from_ufvk(source.ufvk)
    return intent.review_migration(pczt, original, unhex(descriptor.fvk), unhex(descriptor.fingerprint), 0)
  }

  async mixedAccount(wallet, fingerprint) {
    const { accountId, descriptor } = await this.active(fingerprint)
    check(!this.mainnet && (await this.balance(wallet, fingerprint)).active, 'Mixed payments require a synced testnet account')
    return { accountId, fvk: unhex(descriptor.fvk) }
  }

  async notes(wallet, fingerprint) {
    const { accountId, fvk } = await this.mixedAccount(wallet, fingerprint)
    return wallet.mixed_vault_notes(accountId, fvk)
  }

  async mixedPayment(wallet, vault, fingerprint, selection, withWitnesses) {
    const { accountId, fvk } = await this.mixedAccount(wallet, fingerprint)
    const { inputs, nullifiers, targetHeight, pqAddress, pqZats, ironwoodReceiver, ironwoodZats } = selection
    const validAmount = value => typeof value === 'bigint' && value >= 0n && value <= 2100000000000000n
    check(isIndex(targetHeight) && typeof pqAddress === 'string' && validAmount(pqZats) && validAmount(ironwoodZats) &&
      ironwoodReceiver instanceof Uint8Array && [0, 43].includes(ironwoodReceiver.length) &&
      nullifiers.every(n => /^[0-9a-f]{64}$/.test(n)) && new Set(nullifiers).size === nullifiers.length &&
      (inputs.length || nullifiers.length), 'Invalid payment selection')
    const selected = nullifiers.length ? unhex(nullifiers.join('')) : new Uint8Array()
    const funded = await this.device.funded(wallet, vault, inputs)
    let payment = funded.with_ironwood(fvk, fingerprint)
    if (withWitnesses && selected.length) payment = await wallet.add_mixed_vault_notes(accountId, payment, selected)
    return { accountId, payment, selected, outputs: [pqAddress, pqZats, ironwoodReceiver, ironwoodZats] }
  }

  async quoteMixed(wallet, vault, fingerprint, selection) {
    const spec = structuredClone(selection)
    const { payment, outputs } = await this.mixedPayment(wallet, vault, fingerprint, spec, true)
    try {
      return payment.quote_fee(spec.targetHeight, ...outputs)
    } finally {
      payment.free()
    }
  }

  async prepareMixed(wallet, vault, fingerprint, selection) {
    const spec = structuredClone(selection)
    const { accountId, payment, outputs } = await this.mixedPayment(wallet, vault, fingerprint, spec, true)
    const proposal = payment.prepare(spec.targetHeight, ...outputs)
    try {
      check(proposal.fee() === spec.feeZats, 'Vault fee changed')
      const request = proposal.pczt_bytes()
      await wallet.verify_mixed_vault_payment(accountId, proposal, request)
      return { proposal, request }
    } catch (error) {
      proposal.free()
      throw error
    }
  }

  // The selection comes from this device. A peer supplies only the request.
  async reviewMixed(wallet, vault, fingerprint, selection, request, approve) {
    const spec = structuredClone(selection)
    request = request.slice()
    const { accountId, payment, selected, outputs } = await this.mixedPayment(wallet, vault, fingerprint, spec, false)
    const proposal = payment.review_request(request, spec.targetHeight, selected, ...outputs, spec.feeZats)
    try {
      check(spec.feeZats === proposal.fee(), 'Vault fee changed')
      check(await approve({ ...spec, expiryHeight: proposal.expiry_height(), policyHash: hex(proposal.policy_hash()) }) === true,
        'Payment not approved')
      await wallet.verify_mixed_vault_payment(accountId, proposal, request)
      this.#approved.add(proposal)
      return proposal
    } catch (error) {
      proposal.free()
      throw error
    }
  }

  async signMixedBonsai(wallet, vault, fingerprint, proposal, request, phrase, passphrase) {
    check(this.#approved.has(proposal), 'Payment not approved')
    const { accountId } = await this.mixedAccount(wallet, fingerprint)
    const key = vault.usage_key()
    const policy = await this.device.storage.read('policy:' + key)
    this.device.assertActive(vault, policy.value)
    check(proposal.requires_bonsai() && proposal.own_slot() === this.device.slot &&
      hex(proposal.policy_hash()) === policy.value.hash, 'Wrong vault signer')
    await wallet.verify_mixed_vault_payment(accountId, proposal, request)
    return this.device.signWithStore(key, policy, proposal, request, proposal.fee(), phrase, passphrase)
  }

  async mixedSigner(proposal, file, password, fingerprint, sessionId, slots) {
    check(this.#approved.has(proposal) && proposal.nullifiers().length > 0, 'No approved Ironwood spend')
    return this.verify(file, password, fingerprint, share => {
      const key = share.key_package()
      try {
        return proposal.signer(sessionId, slots, key)
      } finally {
        key.fill(0)
      }
    })
  }

  async stageMixed(wallet, vault, fingerprint, proposal, request, frost, replies) {
    const { accountId } = await this.mixedAccount(wallet, fingerprint)
    const name = 'policy:' + vault.usage_key()
    const active = await this.device.storage.read(name)
    this.device.assertActive(vault, active.value)
    const review = { policyHash: hex(proposal.policy_hash()), expiryHeight: proposal.expiry_height() }
    check(review.policyHash === active.value.hash && proposal.own_slot() === this.device.slot &&
      replies.length === (proposal.requires_bonsai() ? this.device.threshold : 0), 'Unexpected mixed payment')
    const result = await wallet.store_mixed_vault_payment(accountId, proposal, request, frost, ...replies)
    return this.device.record(wallet, name, active, accountId, review, result)
  }
}
