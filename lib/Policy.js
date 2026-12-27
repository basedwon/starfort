// lib/Policy.js

// Scoped behavior donor: DBed's accepted Policy, with host data primitives.
const Address = require('./Address')
const { canonical, copy, fail } = require('./Data')

const actions = new Set(['*', 'create', 'read', 'update', 'delete', 'set',
  'del', 'link', 'unlink', 'define', 'revise', 'remove', 'invalidate',
  'materialize', 'patch', 'subscribe', 'export',
  'checkpoint', 'restore', 'truncate', 'migrate', 'upgrade',
  'write', 'copy', 'rename', 'list', 'stat'])
const operators = new Set(['$eq', '$ne', '$in', '$nin', '$gt', '$gte',
  '$lt', '$lte', '$exists'])
const own = (value, key) => value !== null && value !== undefined &&
  Object.prototype.hasOwnProperty.call(value, key)

function invalid(message) {
  throw fail('INVALID_POLICY', message)
}

function verdict(allowed, reason = 'POLICY_DENIED') {
  return Object.freeze({ allowed, ...(allowed ? {} : { reason }) })
}

function path(value) {
  if (typeof value !== 'string' || value.split('.').length > 8 ||
    !value.split('.').every(part => /^[A-Za-z_][A-Za-z0-9_]*$/.test(part) &&
      !['__proto__', 'prototype', 'constructor'].includes(part))) {
    invalid('Invalid policy data path')
  }
  return value.split('.')
}

function lookup(value, parts) {
  for (const part of parts) {
    if (!own(value, part)) return undefined
    value = value[part]
  }
  return value
}

function operand(value, depth = 0) {
  if (depth > 8) invalid('Policy operand is too deep')
  if (typeof value === 'string') {
    if (value.includes('${')) invalid('Executable templates are unsupported')
    if (value.startsWith('$')) {
      if (!value.startsWith('$actor.')) invalid('Unknown policy variable')
      path(value.slice(7))
    }
  } else if (Array.isArray(value)) {
    if (value.length > 128) invalid('Policy operand is too large')
    value.forEach(item => operand(item, depth + 1))
  } else if (value && typeof value === 'object') {
    if (Object.keys(value).length > 128) invalid('Policy operand is too large')
    for (const [key, item] of Object.entries(value)) {
      path(key)
      operand(item, depth + 1)
    }
  }
}

function conditions(value, depth = 0, budget = { count: 0 }) {
  if (!value || Array.isArray(value) || typeof value !== 'object' ||
    depth > 8 || ++budget.count > 128 || Object.keys(value).length > 128) {
    invalid('Invalid policy conditions')
  }
  for (const [key, test] of Object.entries(value)) {
    if (['$and', '$or'].includes(key)) {
      if (!Array.isArray(test) || !test.length || test.length > 128) {
        invalid('Expected bounded condition clauses')
      }
      test.forEach(item => conditions(item, depth + 1, budget))
    } else if (key === '$not') conditions(test, depth + 1, budget)
    else {
      path(key)
      if (test && !Array.isArray(test) && typeof test === 'object' &&
        Object.keys(test).some(name => name.startsWith('$'))) {
        if (Object.keys(test).some(name => !operators.has(name))) {
          invalid('Unknown condition operator')
        }
        for (const [operator, item] of Object.entries(test)) {
          if (['$in', '$nin'].includes(operator) &&
            (!Array.isArray(item) || !item.length)) {
            invalid('Membership conditions need a nonempty array')
          }
          if (operator === '$exists' && typeof item !== 'boolean') {
            invalid('$exists needs a boolean')
          }
          operand(item)
        }
      } else operand(test)
    }
  }
}

function resolve(value, actor) {
  if (typeof value === 'string' && value.startsWith('$actor.')) {
    return lookup(actor, path(value.slice(7)))
  }
  if (Array.isArray(value)) return value.map(item => resolve(item, actor))
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => {
      return [key, resolve(item, actor)]
    }))
  }
  return value
}

function available(value, actor) {
  if (typeof value === 'string' && value.startsWith('$actor.')) {
    return lookup(actor, path(value.slice(7))) !== undefined
  }
  if (Array.isArray(value)) return value.every(item => available(item, actor))
  if (value && typeof value === 'object') {
    return Object.values(value).every(item => available(item, actor))
  }
  return true
}

function compare(actual, operator, expected, stringify) {
  if (operator === '$exists') return (actual !== undefined) === expected
  if (actual === undefined || expected === undefined) return false
  const equal = (a, b) => a !== undefined && b !== undefined &&
    stringify(a) === stringify(b)
  if (operator === '$eq') return equal(actual, expected)
  if (operator === '$ne') return !equal(actual, expected)
  if (operator === '$in') return expected.some(item => equal(actual, item))
  if (operator === '$nin') return !expected.some(item => equal(actual, item))
  if (typeof actual !== typeof expected ||
    !['number', 'string'].includes(typeof actual)) return false
  if (operator === '$gt') return actual > expected
  if (operator === '$gte') return actual >= expected
  if (operator === '$lt') return actual < expected
  return actual <= expected
}

function matches(value, data, actor, stringify) {
  return Object.entries(value).every(([key, test]) => {
    if (key === '$and') return test.every(item =>
      matches(item, data, actor, stringify))
    if (key === '$or') return test.some(item =>
      matches(item, data, actor, stringify))
    if (key === '$not') return !matches(test, data, actor, stringify)
    const actual = lookup(data, path(key))
    const tests = test && !Array.isArray(test) && typeof test === 'object' &&
      Object.keys(test).some(name => name.startsWith('$'))
      ? test : { $eq: test }
    return Object.entries(tests).every(([op, item]) => {
      return compare(actual, op, resolve(item, actor), stringify)
    })
  })
}

function complete(condition, data, links) {
  return Object.entries(condition).every(([key, test]) => {
    if (key === '$not') return complete(test, data, links)
    if (key === '$and' || key === '$or') {
      return test.every(item => complete(item, data, links))
    }
    const field = key.split('.')[0]
    return !links.has(field) || own(data, field)
  })
}

function resourcePath(value, pattern = false) {
  const prefix = pattern && value.endsWith('/**')
    ? value.slice(0, -3) || '/' : value
  if (typeof prefix !== 'string' || !prefix.startsWith('/') ||
    /[\\\\\u0000:*]/.test(prefix) ||
    (prefix !== '/' && prefix.split('/').slice(1).some(part =>
      !part || part === '.' || part === '..'))) invalid('Invalid VFS path')
  return prefix
}

function resourceKey(rule, key) {
  if (rule.keys && ![rule.keys].flat().includes(key)) return false
  if (rule.keyPrefix !== undefined && !key.startsWith(rule.keyPrefix)) {
    return false
  }
  if (rule.paths) {
    try {
      resourcePath(key)
    } catch (error) {
      return false
    }
    if (![rule.paths].flat().some(value => {
      const prefix = resourcePath(value, true)
      return key === prefix || (value.endsWith('/**') &&
        (prefix === '/' || key.startsWith(prefix + '/')))
    })) return false
  }
  return true
}

function validPrefix(prefix, type) {
  if (typeof prefix !== 'string') return false
  if (type === 'kv') return true
  if (type !== 'vfs') return false
  try {
    return prefix === '/' || (prefix.endsWith('/') &&
      !!resourcePath(prefix.slice(0, -1)))
  } catch (error) {
    return false
  }
}

function overlap(...prefixes) {
  const longest = prefixes.reduce((a, b) => a.length > b.length ? a : b)
  return prefixes.every(prefix => longest.startsWith(prefix))
}

function resourceMatches(rule, request) {
  if (!rule.keys && rule.keyPrefix === undefined && !rule.paths) return true
  const key = request.subject === 'database' ? undefined
    : Address.parse(request.target).key
  if (key !== undefined) return resourceKey(rule, key)
  const prefix = request.keyPrefix
  if (prefix === undefined) return !!rule.inverted
  if (!rule.inverted) {
    // A finite set of exact keys/paths cannot cover an unbounded scan. A
    // prefix grant must cover the whole requested domain, never one row.
    return !rule.keys && (rule.keyPrefix === undefined ||
      prefix.startsWith(rule.keyPrefix)) && (!rule.paths ||
      [rule.paths].flat().some(value => value.endsWith('/**') &&
        prefix.startsWith(resourcePath(value, true) === '/' ? '/'
          : resourcePath(value, true) + '/')))
  }
  if (rule.keys) return [rule.keys].flat().some(value =>
    value.startsWith(prefix) && resourceKey(rule, value))
  if (rule.paths) return [rule.paths].flat().some(value => {
    const base = resourcePath(value, true)
    const ownPrefix = rule.keyPrefix || ''
    return (base.startsWith(prefix) && base.startsWith(ownPrefix)) ||
      (value.endsWith('/**') && overlap(prefix, ownPrefix,
        base === '/' ? '/' : base + '/'))
  })
  return overlap(prefix, rule.keyPrefix || '')
}

function list(value, validate) {
  const values = Array.isArray(value) ? value : [value]
  if (!values.length || values.length > 128 ||
    values.some(item => typeof item !== 'string' || !validate(item)) ||
    new Set(values).size !== values.length) invalid('Invalid rule selector')
  return values
}

function primitive(fn, fallback) {
  if (fn === undefined) fn = fallback
  if (typeof fn !== 'function') throw fail('INVALID_OPTIONS')
  return value => {
    const result = fn(value)
    if (result && typeof result.then === 'function') {
      Promise.resolve(result).catch(() => {})
      throw fail('INVALID_OPTIONS', 'Host data primitives must be synchronous')
    }
    return result
  }
}

class Policy {
  constructor(source, options = {}) {
    this.copy = primitive(options.copy, copy)
    this.canonical = primitive(options.canonical, canonical)
    this.scopes = []
    this.links = new Map()
    this.types = new Map()
    this.add(source, 'database')
    for (const [namespace, node] of Object.entries(source.namespaces)) {
      this.add(node, `${namespace}.*`)
      for (const [name, store] of Object.entries(node.stores)) {
        const subject = `${namespace}.${name}`
        this.types.set(subject, store.type)
        this.links.set(subject, new Set(Object.entries(store.fields || {})
          .filter(([, field]) => field.type === 'relation')
          .map(([field]) => field)))
        this.add(store, subject)
        for (const [field, descriptor] of Object.entries(
          (store.type === 'kv' ? store.keys : store.fields) || {},
        )) this.add(descriptor, subject, field, store.type)
        for (const index of store.indexes || []) {
          if (index.access !== undefined ||
            index.config?.access !== undefined) {
            invalid('Index policies are unsupported')
          }
        }
      }
    }
    this.enabled = this.scopes.length > 0
  }
  add(node, scope, field = null, type = null) {
    for (const access of [node.access, node.config?.access]) {
      if (access === undefined) continue
      if (!access || Array.isArray(access) || typeof access !== 'object' ||
        Object.keys(access).length !== 1 || !Array.isArray(access.rules) ||
        access.rules.length > 128) invalid('Expected access.rules array')
      const rules = access.rules.map(input => {
        if (!input || Array.isArray(input) || typeof input !== 'object' ||
          Object.keys(input).some(key => !['action', 'subject', 'role',
            'fields', 'conditions', 'inverted', 'keys', 'keyPrefix',
            'paths', 'reason'].includes(key))) {
          invalid('Unknown rule shape')
        }
        list(input.action, value => actions.has(value))
        if (input.role !== undefined) list(input.role, value => !!value)
        if (input.keys !== undefined) list(input.keys, value => !!value)
        if (input.keyPrefix !== undefined &&
          typeof input.keyPrefix !== 'string') invalid('Invalid key prefix')
        if (input.paths !== undefined) list(input.paths, value => {
          resourcePath(value, true)
          return true
        })
        if (input.fields !== undefined && (!Array.isArray(input.fields) ||
          !input.fields.length)) invalid('Expected field allowlist')
        if (input.fields) list(input.fields, value => {
          path(value)
          if (value.includes('.')) invalid('Nested field selectors unsupported')
          return !field || value === field ||
            (type === 'kv' && value === 'value')
        })
        if (input.reason !== undefined &&
          (typeof input.reason !== 'string' || !input.reason.length)) {
          invalid('Expected public denial reason')
        }
        if (input.inverted !== undefined &&
          typeof input.inverted !== 'boolean') invalid('Invalid inverted rule')
        if (input.conditions !== undefined) conditions(input.conditions)
        const rule = this.copy(input)
        if (rule.subject !== undefined) {
          const normalize = subject => {
            if (subject === '*' || subject === 'database') return subject
            if (!subject.includes('.') && scope !== 'database') {
              subject = `${scope.split('.')[0]}.${subject}`
            }
            const [namespace, store, extra] = subject.split('.')
            try {
              Address.name(namespace)
              if (store !== '*') Address.name(store)
            } catch (error) {
              invalid('Invalid qualified subject')
            }
            if (extra !== undefined) invalid('Invalid qualified subject')
            return subject
          }
          const subjects = list(rule.subject, value => !!value).map(normalize)
          rule.subject = Array.isArray(rule.subject) ? subjects : subjects[0]
        }
        if (field) rule.fields = type === 'kv' ? ['value'] : [field]
        return rule
      })
      this.scopes.push({ scope, field, type, rules })
    }
  }
  applicable(request) {
    const address = request.subject === 'database' ? null
      : Address.parse(request.target)
    return this.scopes.filter(entry => {
      const scope = entry.scope
      if (scope !== 'database' && scope !== request.subject &&
        scope !== `${address?.namespace}.*`) return false
      if (!entry.field) return true
      return entry.type === 'kv' ? address?.key === entry.field
        : request.fields.includes(entry.field)
    })
  }
  rules(request) {
    return this.applicable(request).flatMap(entry => entry.rules.map(rule => {
      return { ...this.copy(rule), subject: rule.subject || request.subject }
    }))
  }
  allows(request, actor) {
    return this.explain(request, actor).allowed
  }
  explain(request, actor) {
    if (request.keyPrefix !== undefined &&
      (!validPrefix(request.keyPrefix, this.types.get(request.subject)) ||
        request.mode !== 'read' || request.action !== 'read' ||
        request.target !== request.subject || request.before !== null ||
        request.after !== null)) {
      return verdict(false, 'INVALID_REQUEST')
    }
    if (request.mode === 'read' && request.action === 'read' &&
      request.target === request.subject) {
      for (const entry of this.scopes) {
        if (entry.scope !== request.subject || entry.type !== 'kv' ||
          (request.keyPrefix !== undefined &&
            !entry.field.startsWith(request.keyPrefix))) continue
        const point = { ...request, target:
          `${request.subject}:${entry.field}` }
        delete point.keyPrefix
        const result = this.explain(point, actor)
        if (!result.allowed) return result
      }
    }
    const entries = this.applicable(request)
    if (!entries.length && !(this.enabled && request.subject === 'database')) {
      return verdict(true)
    }
    const roles = Array.isArray(actor?.roles) ? actor.roles
      : typeof actor?.role === 'string' ? [actor.role] : []
    const rows = [request.before, request.after].filter(row => row !== null)
    const scopeRead = !rows.length && request.mode === 'read' &&
      request.action === 'read' && request.target === request.subject
    const applicable = this.rules(request).filter(rule => {
      if (![rule.action].flat().some(action => {
        return action === '*' || action === request.action
      })) return false
      if (![rule.subject].flat().some(subject => subject === '*' ||
        subject === request.subject ||
        subject === `${request.subject.split('.')[0]}.*`)) return false
      if (rule.role && ![rule.role].flat().some(role => roles.includes(role))) {
        return false
      }
      if (!resourceMatches(rule, request)) return false
      if (!rule.conditions || !Object.keys(rule.conditions).length) return true
      if (!available(rule.conditions, actor)) return !!rule.inverted
      const links = this.links.get(request.subject)
      if (links && rows.some(row => !complete(rule.conditions, row, links))) {
        return !!rule.inverted
      }
      // Unknown candidates cannot prove an ownership grant. Potential denies
      // apply conservatively, including absent point targets, not just scans.
      if (scopeRead || (!rows.length && request.mode === 'read')) {
        return !!rule.inverted
      }
      const checks = rows.map(row =>
        matches(rule.conditions, row, actor, this.canonical))
      return checks.length > 0 && (rule.inverted
        ? checks.some(Boolean) : checks.every(Boolean))
    })
    const fields = request.fields
    const deny = applicable.find(rule => rule.inverted && (!rule.fields ||
      !fields.length || fields.some(field => rule.fields.includes(field))))
    if (deny) return verdict(false, deny.reason)
    const grants = applicable.filter(rule => !rule.inverted)
    if (!fields.length) return verdict(grants.length > 0)
    return verdict(fields.every(field => {
      // A field-only policy protects that field, not otherwise-local columns.
      const protectedField = entries.some(entry => !entry.field ||
        entry.type === 'kv' || entry.field === field)
      return !protectedField || grants.some(rule => {
        return !rule.fields || rule.fields.includes(field)
      })
    }))
  }
}

Policy.path = value => resourcePath(value)
Policy.action = value => value !== '*' && actions.has(value)

module.exports = Policy
