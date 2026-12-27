// test/unit/condition-boundaries.test.js

const { expect } = require('chai')
const { webcrypto } = require('crypto')
const Starfort = require('../..')

async function fortFor(conditions, extra = {}) {
  return Starfort.compile({ models: { Item: { fields: ['name', 'ownerId', 'n'],
    access: { read: { conditions, role: 'owner' } },
  } } }, { crypto: webcrypto,
    resolve: () => ({ id: 'a', roles: ['owner'] }), ...extra })
}

describe('Starfort bounded condition and evidence boundaries', function() {
  for (const test of [
    { $eq: 4 }, { $ne: 5 }, { $in: [3, 4] }, { $nin: [1, 2] },
    { $gt: 3 }, { $gte: 4 }, { $lt: 5 }, { $lte: 4 }, { $exists: true },
  ]) {
    it(`evaluates ${JSON.stringify(test)} without type coercion`, async () => {
      const fort = await fortFor({ n: test })
      const actor = await fort.principal({})
      const request = { action: 'read', subject: 'Item', fields: ['n'],
        before: { n: 4 } }
      expect(fort.can(request, actor)).to.equal(true)
      expect(fort.can({ ...request, before: {} }, actor)).to.equal(false)
      if (!('$ne' in test || '$nin' in test || '$exists' in test)) {
        expect(fort.can({ ...request, before: { n: '4' } }, actor))
          .to.equal(false)
      }
    })
  }

  it('handles boolean branches and nested actor bindings deterministically',
    async () => {
      const fort = await fortFor({ $and: [{ ownerId: '$actor.id' },
        { $or: [{ name: 'A' }, { n: { $gte: 4 } }] },
        { $not: { name: 'Denied' } }] })
      const principal = await fort.principal({})
      const request = { action: 'read', subject: 'Item',
        before: { name: 'A', n: 1, ownerId: 'a' } }
      expect(fort.can(request, principal)).to.equal(true)
      expect(fort.can({ ...request, before: { name: 'A', n: 1 } }, principal))
        .to.equal(false)
    })

  it('rejects deep, oversized and malformed condition operands', async () => {
    let deep = { name: 'A' }
    for (let n = 0; n < 10; n++) deep = { $not: deep }
    for (const condition of [deep,
      { $and: Array.from({ length: 129 }, () => ({ name: 'A' })) },
      { n: { $in: Array.from({ length: 129 }, (_, n) => n) } },
      { n: { $nin: [] } }, { $and: 'not-an-array' },
    ]) {
      const error = await fortFor(condition).catch(error => error)
      expect(error.code).to.equal('INVALID_POLICY')
    }
  })

  it('does not use caller mode to weaken conservative read denials',
    async () => {
      const fort = await fortFor({ name: 'A' })
      const principal = await fort.principal({})
      expect(fort.can({ action: 'read', subject: 'Item', mode: 'write' },
        principal)).to.equal(false)
    })

  it('redacts history, query and cached-projection decisions', async () => {
    const fort = await fortFor({ ownerId: '$actor.id' })
    const principal = await fort.principal({})
    const protectedRow = { name: 'private-value', ownerId: 'other' }
    for (const request of [
      { action: 'read', subject: 'Item', before: protectedRow },
      { action: 'read', subject: 'Item', fields: ['name'],
        before: protectedRow },
      { action: 'subscribe', subject: 'Item', fields: ['name'] },
    ]) {
      const result = fort.check(request, principal)
      expect(result.allowed).to.equal(false)
      expect(Object.keys(result).sort()).to.deep.equal(
        ['allowed', 'reason', 'policyRef', 'policyVersion'].sort())
      expect(JSON.stringify(result)).not.to.include('private-value')
      expect(JSON.stringify(result)).not.to.include('other')
    }
  })

  it('requires a trustworthy provider result rather than a fallback role flag',
    async () => {
      for (const actor of [{ roles: 0, role: 'owner' },
        { roles: '', role: 'owner' }, { roles: [true] }, ['owner']]) {
        const fort = await fortFor({}, { resolve: () => actor })
        expect(await fort.principal({})).to.equal(null)
      }
      const fort = await fortFor({}, { resolve: () => {
        throw new Error('synthetic identity service unavailable')
      } })
      expect(await fort.principal({})).to.equal(null)
    })
})
