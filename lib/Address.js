// lib/Address.js

const { fail } = require('./Data')

const namePattern = /^[A-Za-z][A-Za-z0-9_]*$/

class Address {
  static name(value) {
    if (typeof value !== 'string' || !namePattern.test(value)) {
      throw fail('INVALID_ADDRESS', `Invalid scope name: ${String(value)}`)
    }
    return value
  }
  static key(value) {
    if (typeof value !== 'string' || !value.length) {
      throw fail('INVALID_ADDRESS', 'Keys must be nonempty strings')
    }
    return value
  }
  static store(namespace, store) {
    return `${this.name(namespace)}.${this.name(store)}`
  }
  static target(namespace, store, key) {
    return `${this.store(namespace, store)}:${this.key(key)}`
  }
  static parse(value) {
    if (typeof value !== 'string') {
      throw fail('INVALID_ADDRESS', 'Address must be a string')
    }
    const colon = value.indexOf(':')
    const scope = colon < 0 ? value : value.slice(0, colon)
    const parts = scope.split('.')
    if (parts.length !== 2) {
      throw fail('INVALID_ADDRESS', `Invalid address: ${value}`)
    }
    const [namespace, store] = parts.map(part => this.name(part))
    return { namespace, store,
      ...(colon < 0 ? {} : { key: this.key(value.slice(colon + 1)) }) }
  }
}

module.exports = Address
