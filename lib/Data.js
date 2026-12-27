// lib/Data.js

function fail(code, message) {
  return Object.assign(new Error(message || code), { code })
}

function copy(value, seen = new Set()) {
  if (value === null || typeof value === 'string' ||
    typeof value === 'boolean') return value
  if (typeof value === 'number' && Number.isFinite(value) &&
    !Object.is(value, -0)) return value
  if (!value || typeof value !== 'object' || seen.has(value)) {
    throw fail('INVALID_POLICY', 'Expected acyclic portable JSON')
  }
  const array = Array.isArray(value)
  const proto = Object.getPrototypeOf(value)
  if (proto !== (array ? Array.prototype : Object.prototype) &&
    !(proto === null && !array)) throw fail('INVALID_POLICY')
  const keys = Reflect.ownKeys(value)
  if (array && keys.length !== value.length + 1) throw fail('INVALID_POLICY')
  seen.add(value)
  const entries = []
  for (const key of keys) {
    if (array && key === 'length') continue
    const descriptor = Object.getOwnPropertyDescriptor(value, key)
    if (typeof key !== 'string' || !descriptor.enumerable ||
      !Object.prototype.hasOwnProperty.call(descriptor, 'value') ||
      (array && (!/^(0|[1-9][0-9]*)$/.test(key) ||
        Number(key) >= value.length))) throw fail('INVALID_POLICY')
    entries.push([key, copy(descriptor.value, seen)])
  }
  seen.delete(value)
  return array ? entries.map(([, item]) => item) : Object.fromEntries(entries)
}

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(key =>
      `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`
  }
  return JSON.stringify(value)
}

function freeze(value) {
  if (value && typeof value === 'object') {
    Object.values(value).forEach(freeze)
    Object.freeze(value)
  }
  return value
}

async function digest(domain, value, crypto = globalThis.crypto) {
  if (!crypto?.subtle) throw fail('CRYPTO_UNAVAILABLE')
  const bytes = new TextEncoder().encode(`starfort.${domain}.v1\n` +
    canonical(value))
  const result = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  return { bytes, ref: 'sha256:' + Array.from(result, byte =>
    byte.toString(16).padStart(2, '0')).join('') }
}

module.exports = { copy, canonical, freeze, fail, digest }
