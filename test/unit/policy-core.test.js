// test/unit/policy-core.test.js

const { expect } = require('chai')
const { webcrypto, createHash } = require('crypto')
const Starfort = require('../..')

function source() {
  return { version: 1, models: { Person: {
    fields: ['id', 'name', 'ownerId', 'secret'], access: {
      read: { role: 'reader' },
      update: [{ role: 'admin' }, { role: 'owner', fields: ['name'],
        conditions: { ownerId: '$actor.id' } }],
    },
  } } }
}

async function compile(definition = source(), extra = {}) {
  return Starfort.compile(definition, { crypto: webcrypto,
    resolve: input => ({ reader: { id: 'a', roles: ['reader'] },
      owner: { id: 'a', roles: ['owner'] },
      admin: { id: 'admin', roles: ['admin'] } })[input?.session], ...extra })
}

function update(after = { id: 'p', name: 'After', ownerId: 'a' }) {
  return { action: 'update', subject: 'Person', fields: ['name'],
    before: { id: 'p', name: 'Before', ownerId: 'a' }, after }
}

describe('Starfort standalone compiled policy', function() {
  it('has deterministic hashes and detached export', async () => {
    const original = source()
    const fort = await compile(original)
    const reordered = { models: original.models, version: 1 }
    const second = await compile(reordered)
    expect(fort.policyRef).to.match(/^sha256:[a-f0-9]{64}$/)
    expect(fort.policyVersion).to.equal(1)
    expect(second.policyRef).to.equal(fort.policyRef)
    original.models.Person.access.read = false
    const exported = fort.export()
    expect(exported.models.Person.access.read)
      .to.deep.equal({ role: 'reader' })
    exported.models.Person.access.read = false
    expect(fort.export().models.Person.access.read)
      .to.deep.equal({ role: 'reader' })
    expect(Object.isFrozen(fort)).to.equal(true)
  })

  it('pins the policy hash to its exact canonical domain bytes', async () => {
    const fort = await compile({ version: 1, models: { Note: {
      fields: ['title'], access: { read: true },
    } } })
    const bytes = 'starfort.policy.v1\n' +
      '{"models":{"Note":{"access":{"read":true},"fields":["title"]}},' +
      '"version":1}'
    expect(fort.policyRef).to.equal('sha256:' +
      createHash('sha256').update(bytes).digest('hex'))
  })

  it('does not accept self-asserted, forged or another policy principal',
    async () => {
      const fort = await compile()
      const raw = { id: 'admin', roles: ['admin'], trusted: true }
      expect(fort.check(update(), raw).reason).to.equal('UNTRUSTED_PRINCIPAL')
      const forged = await fort.principal({ user: raw, roles: ['admin'] })
      expect(forged).to.equal(null)
      const other = await compile()
      const token = await other.principal({ session: 'admin' })
      expect(fort.can(update(), token)).to.equal(false)
    })

  it('captures provider-owned principal state and supports explicit revocation',
    async () => {
      const actor = { id: 'a', roles: ['owner'] }
      const fort = await compile(source(), { resolve: () => actor })
      const token = await fort.principal({})
      actor.roles.length = 0
      expect(fort.can(update(), token)).to.equal(true)
      expect(fort.revoke(token)).to.equal(true)
      expect(fort.revoke(token)).to.equal(false)
      expect(fort.can(update(), token)).to.equal(false)
      expect(fort.can(update(), await fort.principal({}))).to.equal(false)
    })

  it('evaluates both ownership images and derives omitted modified fields',
    async () => {
      const fort = await compile()
      const actor = await fort.principal({ session: 'owner' })
      expect(fort.can(update(), actor)).to.equal(true)
      const transfer = update({ id: 'p', name: 'After', ownerId: 'other' })
      expect(fort.can(transfer, actor)).to.equal(false)
      const hidden = update({ id: 'p', name: 'After', ownerId: 'a',
        secret: 'underdeclared' })
      expect(fort.can(hidden, actor)).to.equal(false)
      expect(fort.check(update(), actor).allowed).to.equal(true)
      expect(Object.isFrozen(fort.check(update(), actor))).to.equal(true)
    })

  it('applies explicit denials independently of rule order', async () => {
    const definition = source()
    definition.models.Person.access.update.push({ role: 'admin',
      fields: ['secret'], inverted: true })
    for (const order of [false, true]) {
      if (order) definition.models.Person.access.update.reverse()
      const fort = await compile(definition)
      const actor = await fort.principal({ session: 'admin' })
      expect(fort.can(update({ id: 'p', name: 'After', ownerId: 'a',
        secret: 'denied' }), actor)).to.equal(false)
      expect(fort.can(update(), actor)).to.equal(true)
    }
  })

  it('recovers can/cannot/has and field chaining over one decision',
    async () => {
      const fort = await compile()
      const ability = await fort.for({ session: 'owner' })
      const person = { _type: 'Person', id: 'p', name: 'Before', ownerId: 'a' }
      expect(ability.can('update', person, 'name')).to.equal(true)
      expect(ability.can('update').on(person).access('secret'))
        .to.equal(false)
      expect(ability.can('update').on(person).fields()).to.deep.equal(['name'])
      expect(ability.cannot('update', person, 'name')).to.equal(0)
      expect(ability.cannot('update', person, 'secret'))
        .to.equal('POLICY_DENIED')
      expect(ability.has('owner')).to.equal(true)
      expect(ability.has(['owner', 'admin'])).to.equal(false)
      expect(ability.has([])).to.equal(false)
    })

  it('preserves explicit public denial reasons through cannot', async () => {
    const fort = await compile({ models: { post: { access: {
      delete: { inverted: true, reason: 'Deletion disabled' },
    } } } })
    const ability = await fort.for({ session: 'reader' })
    expect(ability.cannot('delete', 'post')).to.equal('Deletion disabled')
    expect(ability.can('delete', 'post')).to.equal(false)
    expect(() => ability.access('title')).to.throw('Missing action or subject')
  })

  it('recovers historical schema booleans and field discovery',
    async () => {
      const fort = await compile({ schema: { post: {
        read: true, delete: false,
        update: { role: 'admin', fields: ['title'] },
      } } })
      const ability = await fort.for({ session: 'admin' })
      expect(ability.can('read', 'post')).to.equal(true)
      expect(ability.can('delete', 'post')).to.equal(false)
      expect(ability.can('update').on('post').fields()).to.deep.equal(['title'])
    })

  it('merges historical metadata and schema fields', async () => {
    const fort = await compile({ models: { post: ['title'] },
      schema: { post: { read: true, update: { role: 'admin' } } } })
    const ability = await fort.for({ session: 'admin' })
    expect(ability.can('update').on('post').fields()).to.deep.equal(['title'])
  })

  it('retains config.access protection on model descriptors', async () => {
    const fort = await compile({ models: { Item: { fields: ['name'],
      config: { access: { rules: [{ action: 'read', role: 'admin' }] } },
    } } })
    const reader = await fort.for({ session: 'reader' })
    const admin = await fort.for({ session: 'admin' })
    expect(reader.can('read', 'Item')).to.equal(false)
    expect(admin.can('read', 'Item')).to.equal(true)
  })

  it('rejects ambiguous aliases, malformed versions and unknown model fields',
    async () => {
      for (const definition of [{ models: { Person: {}, 'models.Person': {} } },
        { version: 0 }, { version: 1.5 },
        { models: { 'models.Person:p': {} } },
        { models: { Person: { access: { read: true }, typo: true } } }]) {
        expect((await compile(definition).catch(error => error)).code)
          .to.equal('INVALID_POLICY')
      }
    })

  it('normalizes explicit namespace selectors without inherited-name scopes',
    async () => {
      const fort = await compile({ models: { 'constructor.Item': ['name'] },
        rules: [{ action: 'read', subject: 'constructor.*', role: 'reader' }],
      })
      const ability = await fort.for({ session: 'reader' })
      expect(ability.can('read', 'constructor.Item')).to.equal(true)
      expect(ability.can('read', 'constructor.toString')).to.equal(false)
    })

  it('denies empty protected scopes and keeps local scopes usable',
    async () => {
      const fort = await compile({ models: { Open: { fields: ['id'] },
        Closed: { fields: ['id'], access: {} } } })
      const actor = await fort.principal({ session: 'reader' })
      expect(fort.can({ action: 'read', subject: 'Open' }, actor))
        .to.equal(true)
      expect(fort.can({ action: 'read', subject: 'Closed' }, actor))
        .to.equal(false)
      expect(fort.can({ action: 'read', subject: 'Unknown' }, actor))
        .to.equal(false)
      expect(fort.can({ action: 'invented', subject: 'Open' }, actor))
        .to.equal(false)
    })

  it('does not grant conditional reads for unknown candidates',
    async () => {
      const definition = source()
      definition.models.Person.access.read = {
        conditions: { ownerId: '$actor.id' }, role: 'owner',
      }
      const fort = await compile(definition)
      const token = await fort.principal({ session: 'owner' })
      expect(fort.can({ action: 'read', subject: 'Person' }, token))
        .to.equal(false)
      expect(fort.can({ action: 'read', subject: 'Person',
        before: { ownerId: 'a' }, fields: ['ownerId'] }, token)).to.equal(true)
    })

  it('keeps absent relationships unknown under negation', async () => {
    const definition = source()
    definition.models.Person.fields = { name: 'string', groups: {
      type: 'relation' } }
    definition.models.Person.access.read = { role: 'reader',
      conditions: { $not: { groups: { $eq: ['g'] } } } }
    const fort = await compile(definition)
    const token = await fort.principal({ session: 'reader' })
    const request = { action: 'read', subject: 'Person', fields: ['name'],
      before: { name: 'Unknown' } }
    expect(fort.can(request, token)).to.equal(false)
    request.before.groups = []
    expect(fort.can(request, token)).to.equal(true)
  })

  it('inherits database, namespace, store and field scopes without leakage',
    async () => {
      const fort = await compile({ version: 1, namespaces: { app: { stores: {
        Person: { type: 'repo', fields: { name: { type: 'string' },
          secret: { type: 'string', access: { rules: [
            { action: 'read', role: 'admin' },
          ] } } } },
        Other: { type: 'repo', fields: { name: { type: 'string' } } },
      } } } })
      const reader = await fort.principal({ session: 'reader' })
      expect(fort.can({ action: 'read', subject: 'app.Person',
        fields: ['name'] }, reader)).to.equal(true)
      expect(fort.can({ action: 'read', subject: 'app.Person',
        fields: ['secret'] }, reader)).to.equal(false)
      expect(fort.can({ action: 'read', subject: 'app.Other',
        fields: ['name'] }, reader)).to.equal(true)
    })

  for (const conditions of [
    { ownerId: '${execute()}' }, { ownerId: '$context.actor.id' },
    { ownerId: '$actor.constructor.name' }, { name: { $regex: '.*' } },
    { $or: [] }, { name: { $exists: 'yes' } },
  ]) {
    it(`rejects unsafe/unknown conditions ${JSON.stringify(conditions)}`,
      async () => {
        const definition = source()
        definition.models.Person.access.read = { conditions }
        const error = await compile(definition).catch(error => error)
        expect(error).to.be.instanceOf(Error)
        expect(error.code).to.equal('INVALID_POLICY')
      })
  }

  it('rejects accessors and cycles without running getters', async () => {
    let calls = 0
    const definition = {}
    Object.defineProperty(definition, 'models', { enumerable: true,
      get: () => {
        calls++
        return {}
      },
    })
    expect((await compile(definition).catch(error => error)).code)
      .to.equal('INVALID_POLICY')
    expect(calls).to.equal(0)
    const cyclic = {}
    cyclic.self = cyclic
    expect((await compile(cyclic).catch(error => error)).code)
      .to.equal('INVALID_POLICY')
  })
})
