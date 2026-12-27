// lib/Starfort.js

const Policy = require('./Policy')
const Models = require('./Models')
const Address = require('./Address')
const Authority = require('./Authority')
const { copy, freeze, fail, digest } = require('./Data')

const states = new WeakMap()
const principals = new WeakMap()

function decision(fort, allowed, reason) {
  return Object.freeze({ allowed, ...(allowed ? {} : { reason }),
    policyVersion: fort.policyVersion, policyRef: fort.policyRef })
}

function issue(fort, actor) {
  if (!actor) return null
  const state = states.get(fort)
  const principal = copy(actor)
  if (typeof principal !== 'object' || Array.isArray(principal)) {
    throw fail('INVALID_PRINCIPAL')
  }
  const property = [state.models.prop.roles, 'roles', 'role'].find(key =>
    Object.prototype.hasOwnProperty.call(principal, key))
  principal.roles = property === undefined ? [] : principal[property]
  if (typeof principal.roles === 'string') principal.roles = [principal.roles]
  if (!Array.isArray(principal.roles) ||
    principal.roles.some(role => typeof role !== 'string' || !role)) {
    throw fail('INVALID_PRINCIPAL')
  }
  const token = Object.freeze({})
  principals.set(token, { fort, actor: freeze(principal) })
  return token
}

function requestOf(state, input) {
  const { copy, canonical } = state.data
  const request = copy(input)
  if (!Policy.action(request.action)) throw fail('INVALID_REQUEST')
  const subject = Models.subject(request.subject ||
    request.target?.split(':')[0] || '')
  const model = state.models.models.get(subject)
  if (subject !== 'database' && !model) throw fail('UNKNOWN_SUBJECT')
  let target = request.target
  if (target) {
    const colon = target.indexOf(':')
    const scope = Models.subject(colon < 0 ? target : target.slice(0, colon))
    target = scope + (colon < 0 ? '' : target.slice(colon))
    if (scope !== subject) throw fail('INVALID_REQUEST')
  } else {
    const key = request.path === undefined ? request.key : request.path
    target = subject + (key === undefined ? '' : ':' + Address.key(key))
  }
  if (subject !== 'database') {
    const address = Address.parse(target)
    for (const supplied of [request.key, request.path]) {
      if (supplied !== undefined && supplied !== address.key) {
        throw fail('INVALID_REQUEST')
      }
    }
    if (model.type === 'vfs' && address.key !== undefined) {
      Policy.path(address.key)
    }
  }
  const before = request.before === undefined ? null : request.before
  const after = request.after === undefined ? null : request.after
  if (request.fields !== undefined && !Array.isArray(request.fields)) {
    throw fail('INVALID_REQUEST')
  }
  const fields = new Set(request.fields || [])
  if ([...fields].some(field => typeof field !== 'string' || !field)) {
    throw fail('INVALID_REQUEST')
  }
  const mutation = !['read', 'subscribe', 'list', 'stat', 'export']
    .includes(request.action)
  if (mutation || request.fields === undefined) {
    if (model?.type === 'kv') fields.add('value')
    else if (model && before === null && after === null &&
      request.fields === undefined) {
      model.fields.forEach(field => fields.add(field))
    } else {
      for (const field of new Set([...Object.keys(before || {}),
        ...Object.keys(after || {})])) {
        if (!mutation || canonical(before?.[field]) !==
          canonical(after?.[field])) fields.add(field)
      }
    }
  }
  if (model && model.type !== 'kv' && [...fields].some(field =>
    !model.fields.includes(field))) throw fail('UNKNOWN_FIELD')
  const mode = mutation ? 'write' : 'read'
  if (request.mode !== undefined && request.mode !== mode) {
    throw fail('INVALID_REQUEST')
  }
  return { ...request, subject, target, before, after,
    fields: [...fields], mode,
  }
}

class Starfort {
  constructor(source, options = {}) {
    let models
    let policy
    try {
      models = new Models(source)
      policy = new Policy(models.schema, options)
    } catch (error) {
      if (['INVALID_POLICY', 'INVALID_OPTIONS'].includes(error.code)) {
        throw error
      }
      throw fail('INVALID_POLICY', 'Invalid model source')
    }
    // Historical field discovery from explicit and model-level rules.
    for (const entry of policy.scopes) {
      for (const rule of entry.rules) {
        for (const name of [rule.subject || entry.scope].flat()) {
          const model = models.models.get(name)
          if (model) model.fields = [...new Set([...model.fields,
            ...[rule.fields || []].flat().filter(field => field !== '*')])]
        }
      }
    }
    for (const name of ['resolve', 'verifySignature', 'resolvePolicy',
      'resolveEffects', 'decodeEffects']) {
      if (options[name] !== undefined && typeof options[name] !== 'function') {
        throw fail('INVALID_OPTIONS')
      }
    }
    states.set(this, { models, policy, options: { ...options },
      data: { copy: policy.copy, canonical: policy.canonical } })
    Object.defineProperty(this, 'policyVersion', { value: models.version,
      enumerable: true })
  }
  static async compile(source, options = {}) {
    const fort = new this(source, options)
    await fort.ready()
    return fort
  }
  static operation(input, options = {}) {
    return Authority.prepare(input, options)
  }
  static compileScopes(source, options = {}) {
    // Host adapter seam: Authorization owns resolving trusted principals.
    return new Policy(source, options)
  }
  async ready() {
    const state = states.get(this)
    if (!state.ready) state.ready = digest('policy', state.models.source,
      state.options.crypto).then(identity => {
      Object.defineProperty(this, 'policyRef', { value: identity.ref,
        enumerable: true })
      return Object.freeze(this)
    })
    return state.ready
  }
  export() {
    return copy(states.get(this).models.source)
  }
  async principal(context) {
    const { options } = states.get(this)
    await this.ready()
    if (!options.resolve) return null
    try {
      return issue(this, await options.resolve(context))
    } catch (error) {
      return null
    }
  }
  revoke(principal) {
    if (principals.get(principal)?.fort !== this) return false
    return principals.delete(principal)
  }
  check(input, principal = null) {
    const state = states.get(this)
    if (!this.policyRef) return decision(this, false, 'POLICY_NOT_READY')
    const authenticated = principals.get(principal)
    if (state.policy.enabled && authenticated?.fort !== this) {
      return decision(this, false, 'UNTRUSTED_PRINCIPAL')
    }
    try {
      const request = requestOf(state, input)
      const result = state.policy.explain(request, authenticated?.actor || null)
      return decision(this, result.allowed, result.reason)
    } catch (error) {
      return decision(this, false, 'INVALID_REQUEST')
    }
  }
  checkAll(effects, principal = null) {
    if (!Array.isArray(effects) || !effects.length) {
      return decision(this, false, 'INVALID_EFFECTS')
    }
    for (const effect of effects) {
      const result = this.check(effect, principal)
      if (!result.allowed) return result
    }
    return decision(this, true)
  }
  can(request, principal) {
    return this.check(request, principal).allowed
  }
  cannot(request, principal) {
    const result = this.check(request, principal)
    return result.allowed ? 0 : result.reason
  }
  async for(context) {
    return new Ability(this, await this.principal(context))
  }
  async verifySigned(input) {
    await this.ready()
    const state = states.get(this)
    return Authority.verify(input, state.options, async evidence => {
      const { policy, actor, effects } = evidence
      if (!states.has(policy)) return decision(this, false, 'UNKNOWN_POLICY')
      await policy.ready()
      const decoded = state.options.decodeEffects
        ? await state.options.decodeEffects(copy(effects)) : effects
      if (!Array.isArray(decoded) || decoded.length !== effects.length) {
        return decision(policy, false, 'INVALID_EFFECTS')
      }
      return policy.checkAll(decoded, issue(policy, actor))
    })
  }
}

class Ability {
  constructor(fort, principal) {
    this.fort = fort
    this.principal = principal
  }
  can(action, subject, field) {
    if (typeof action !== 'string' || !action) {
      throw fail('INVALID_REQUEST', 'Missing action')
    }
    if (arguments.length === 1) {
      this.action = action
      return this
    }
    return this.fort.check(this.request(action, subject, field),
      this.principal).allowed
  }
  request(action, subject, field) {
    const state = states.get(this.fort)
    const object = subject && typeof subject === 'object'
    const data = object ? state.data.copy(subject) : null
    const name = object ? data[state.models.prop.type] : subject
    if (object) delete data[state.models.prop.type]
    return { action, subject: name,
      ...(object ? { before: data, after: data } : {}),
      ...(field === undefined ? {} : { fields: [field] }) }
  }
  on(subject) {
    this.subject = subject
    return this
  }
  access(field) {
    if (!this.action || !this.subject) {
      throw fail('INVALID_REQUEST', 'Missing action or subject')
    }
    return this.can(this.action, this.subject, field)
  }
  fields() {
    if (!this.action || !this.subject) {
      throw fail('INVALID_REQUEST', 'Missing action or subject')
    }
    const state = states.get(this.fort)
    const subject = typeof this.subject === 'object'
      ? state.data.copy(this.subject)[state.models.prop.type] : this.subject
    const model = state.models.models.get(Models.subject(subject))
    return (model?.fields || []).filter(field => this.access(field))
  }
  cannot(action, subject, field) {
    return this.fort.cannot(this.request(action, subject, field),
      this.principal)
  }
  has(roles) {
    const actor = principals.get(this.principal)?.actor
    const requested = [roles].flat()
    return !!requested.length && requested.every(role =>
      actor?.roles.includes(role))
  }
}

module.exports = Starfort
