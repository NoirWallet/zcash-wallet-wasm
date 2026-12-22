// The application supplies its unlocked authenticated storage codec. Bind each
// ciphertext to its record name so it cannot be substituted for another record.
const database = 'noir-vault'
const records = 'records'
const utf8 = new TextEncoder()

// The key is managed by the wallet, never persisted alongside the ciphertext.
export function walletCodec(key) {
  if (key?.algorithm?.name !== 'AES-GCM' || key.extractable) throw new Error('Expected a protected wallet key')
  return {
    async seal(id, plain) {
      const iv = crypto.getRandomValues(new Uint8Array(12))
      const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8.encode(id) }, key, plain)
      const bytes = new Uint8Array(iv.length + data.byteLength)
      bytes.set(iv)
      bytes.set(new Uint8Array(data), iv.length)
      return bytes
    },
    async open(id, bytes) {
      const params = { name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: utf8.encode(id) }
      return new Uint8Array(await crypto.subtle.decrypt(params, key, bytes.subarray(12)))
    },
  }
}

function request(req) {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
}

export class VaultStorage {
  static async open(namespace, codec) {
    if (typeof namespace !== 'string' || !namespace || !codec?.seal || !codec?.open) throw new Error('Vault storage requires an unlocked wallet')
    const req = indexedDB.open(database, 1)
    req.onupgradeneeded = () => req.result.createObjectStore(records)
    return new VaultStorage(await request(req), namespace, codec)
  }

  constructor(db, namespace, codec) {
    this.db = db
    this.prefix = JSON.stringify(namespace) + ':'
    this.codec = codec
    db.onversionchange = () => db.close()
  }

  close() { this.db.close() }

  async read(name) {
    const id = this.prefix + name
    const row = await request(this.db.transaction(records).objectStore(records).get(id))
    if (!row) return { revision: 0, value: null }
    const plain = await this.codec.open(id + ':' + row.revision, row.bytes)
    try {
      return { revision: row.revision, value: JSON.parse(new TextDecoder().decode(plain)) }
    } finally {
      plain.fill(0)
    }
  }

  // Seal outside the transaction. Check every revision before writing any record.
  async commit(changes) {
    const pending = await Promise.all(Object.entries(changes).map(async ([name, change]) => {
      const id = this.prefix + name
      const revision = change.revision + 1
      if (!Number.isSafeInteger(revision) || revision < 1) throw new Error('Invalid vault revision')
      const plain = utf8.encode(JSON.stringify(change.value))
      try {
        const bytes = await this.codec.seal(id + ':' + revision, plain)
        if (!(bytes instanceof Uint8Array) || !bytes.length) throw new Error('Missing encrypted vault data')
        return { id, revision, bytes }
      } finally {
        plain.fill(0)
      }
    }))
    const tx = this.db.transaction(records, 'readwrite', { durability: 'strict' })
    const store = tx.objectStore(records)
    return new Promise((resolve, reject) => {
      tx.oncomplete = () => resolve(true)
      tx.onabort = () => reject(tx.error ?? new Error('Vault changed in another session'))
      let remaining = pending.length
      for (const { id, revision } of pending) {
        const lookup = store.get(id)
        lookup.onsuccess = () => {
          if ((lookup.result?.revision ?? 0) !== revision - 1) {
            tx.abort()
            return
          }
          if (--remaining === 0) {
            for (const { id, revision, bytes } of pending) store.put({ revision, bytes }, id)
          }
        }
      }
    })
  }
}
