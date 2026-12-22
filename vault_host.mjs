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

async function verifyStored(wallet, receipt) {
  check(receipt.network === 'testnet' && /^[0-9a-f]{64}$/.test(receipt.txId), 'Invalid vault payment')
  const raw = await wallet.get_stored_transaction_bytes(receipt.txId)
  check(raw?.length === receipt.rawTxLen &&
    hex(new Uint8Array(await crypto.subtle.digest('SHA-256', raw))) === receipt.rawTxSha256, 'Stored transaction changed')
}
