// lib/Models.js

const Address = require('./Address')
const { copy, fail } = require('./Data')

function subject(value) {
  if (typeof value !== 'string' || !value) throw fail('INVALID_POLICY')
  if (value === '*' || value === 'database') return value
  const name = value.includes('.') ? value : `models.${value}`
  const parts = name.split('.')
  if (parts.length === 2 && parts[1] === '*') Address.name(parts[0])
  else if (Address.parse(name).key !== undefined) throw fail('INVALID_POLICY')
  return name
}

function rules(value, model) {
  if (value === undefined) return undefined
  if (value && Array.isArray(value.rules)) return value
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw fail('INVALID_POLICY', 'Expected model access actions')
  }
  const expanded = []
  for (const [action, definition] of Object.entries(value)) {
    for (const item of Array.isArray(definition) ? definition : [definition]) {
      let rule
      if (typeof item === 'boolean') rule = { inverted: !item }
      else if (item && typeof item === 'object' && !Array.isArray(item)) {
        rule = item
      } else throw fail('INVALID_POLICY', 'Invalid model rule')
      expanded.push({ action, subject: model, ...rule })
    }
  }
  return { rules: expanded }
}

function fields(input) {
  if (input === undefined) return {}
  if (input && typeof input === 'object' && !Array.isArray(input)) {
    return Object.fromEntries(Object.entries(input).map(([key, descriptor]) => {
      Address.name(key)
      return [key, typeof descriptor === 'string'
        ? { type: descriptor } : descriptor]
    }))
  }
  if (!Array.isArray(input)) throw fail('INVALID_POLICY', 'Invalid fields')
  return Object.fromEntries(input.map(item => {
    const key = typeof item === 'string' ? item.split(':')[0] : item?.key
    Address.name(key)
    return [key, { type: 'string' }]
  }))
}

class Models {
  constructor(input) {
    if (Array.isArray(input)) input = { rules: input }
    this.source = copy(input)
    const source = this.source
    if (!source || typeof source !== 'object' || Array.isArray(source)) {
      throw fail('INVALID_POLICY', 'Expected policy object')
    }
    if (!source.namespaces && ['rules', 'models', 'schema', 'prop', 'version']
      .some(key => key in source) && Object.keys(source).some(key =>
        !['rules', 'models', 'schema', 'prop', 'version'].includes(key))) {
      throw fail('INVALID_POLICY', 'Unknown policy definition field')
    }
    if (source.version !== undefined &&
      (!Number.isSafeInteger(source.version) || source.version < 1)) {
      throw fail('INVALID_POLICY', 'Invalid policy version')
    }
    this.version = source.version || 1
    this.prop = { roles: 'roles', type: '_type', ...(source.prop || {}) }
    for (const [key, value] of Object.entries(this.prop)) {
      if (!['roles', 'type'].includes(key) || typeof value !== 'string' ||
        !/^[A-Za-z_][A-Za-z0-9_]*$/.test(value) ||
        ['__proto__', 'constructor', 'prototype'].includes(value)) {
        throw fail('INVALID_POLICY', 'Invalid principal/type property')
      }
    }
    if (source.namespaces) {
      this.schema = source
    } else {
      const definitions = { ...(source.schema || source.models ||
        (source.rules || source.version || source.prop ? {} : source)) }
      if (source.schema && source.models) {
        for (const [name, metadata] of Object.entries(source.models)) {
          const model = Array.isArray(metadata) ? { fields: metadata }
            : metadata
          const declared = definitions[name] || {}
          definitions[name] = { ...model, ...declared,
            fields: { ...fields(model.fields), ...fields(declared.fields) } }
        }
      }
      this.schema = { version: this.version, namespaces: Object.create(null) }
      if (source.rules !== undefined) {
        if (!Array.isArray(source.rules)) throw fail('INVALID_POLICY')
        this.schema.access = { rules: source.rules.map(rule => ({ ...rule,
          ...(rule.subject === undefined ? {} : { subject:
            Array.isArray(rule.subject) ? rule.subject.map(subject)
              : subject(rule.subject) }),
        })) }
      }
      for (const [name, definition] of Object.entries(definitions)) {
        const model = Array.isArray(definition) ? { fields: definition }
          : definition
        const qualified = subject(name)
        const address = Address.parse(qualified)
        if (!model || typeof model !== 'object' || Array.isArray(model)) {
          throw fail('INVALID_POLICY', 'Invalid model')
        }
        if (model.access !== undefined && Object.keys(model).some(key =>
          !['fields', 'access', 'type', 'keys', 'config'].includes(key))) {
          throw fail('INVALID_POLICY', 'Unknown model property')
        }
        const declared = fields(model.fields)
        const access = model.access || Object.fromEntries(
          Object.entries(model).filter(([key]) =>
            !['fields', 'type', 'keys', 'config'].includes(key)))
        const store = { type: model.type || 'repo', fields: declared }
        if (model.config !== undefined) store.config = model.config
        if (store.type === 'kv') store.keys = fields(model.keys)
        if (model.access !== undefined || Object.keys(access).length) {
          store.access = rules(access, qualified)
        }
        const namespace = this.schema.namespaces[address.namespace] ||
          { stores: Object.create(null) }
        if (Object.prototype.hasOwnProperty.call(namespace.stores,
          address.store)) throw fail('INVALID_POLICY', 'Duplicate model')
        namespace.stores[address.store] = store
        this.schema.namespaces[address.namespace] = namespace
      }
      // Historical rule-only definitions discover explicit subjects.
      for (const rule of this.schema.access?.rules || []) {
        for (const name of [rule.subject].flat()) {
          if (!name || name === '*' || name === 'database' ||
            name.endsWith('.*')) continue
          const address = Address.parse(name)
          const namespace = this.schema.namespaces[address.namespace] ||
            { stores: Object.create(null) }
          namespace.stores[address.store] ||= { type: 'repo', fields: {} }
          this.schema.namespaces[address.namespace] = namespace
        }
      }
    }
    this.models = new Map()
    for (const [namespace, node] of Object.entries(this.schema.namespaces)) {
      Address.name(namespace)
      for (const [name, store] of Object.entries(node.stores)) {
        Address.name(name)
        if (!['repo', 'kv', 'vfs', 'view', 'series', 'vector']
          .includes(store.type)) {
          throw fail('INVALID_POLICY', 'Unknown model type')
        }
        this.models.set(`${namespace}.${name}`, { type: store.type,
          fields: Object.keys(store.type === 'kv' ? store.keys || {}
            : store.fields || {}) })
      }
    }
  }
}

Models.subject = subject

module.exports = Models
