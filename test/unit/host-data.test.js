// test/unit/host-data.test.js

const { expect } = require('chai')
const { webcrypto } = require('crypto')
const Starfort = require('../..')
const Data = require('../../lib/Data')
const { peer, source } = require('../fakes/group-peer')

const options = { crypto: webcrypto }

async function receiver(fixture, decodeEffects) {
  return Starfort.compile(source(2), { ...options, decodeEffects,
    verifySignature: fixture.verifySignature,
    resolvePolicy: () => ({ status: 'ordered', group: 'g',
      frontier: { writer: 1 }, policy: fixture.original,
      actor: { id: 'alice', roles: ['member'] } }),
    resolveEffects: input => fixture.records.get(input.operation.sourceRef),
  })
}

describe('Starfort explicit host data and signed effect decoding', () => {
  it('uses host primitives without trusting a narrowed changed-field list',
    async () => {
      let copies = 0
      let comparisons = 0
      const fort = await Starfort.compile({ models: { Item: {
        fields: ['name', 'secret'], access: {
          update: { role: 'member', fields: ['name'] },
        },
      } } }, { ...options, resolve: () => ({ roles: ['member'] }),
        copy: value => { copies++; return Data.copy(value) },
        canonical: value => { comparisons++; return Data.canonical(value) },
      })
      const principal = await fort.principal(null)
      copies = comparisons = 0
      const result = fort.check({ action: 'update', subject: 'Item',
        fields: ['name'], before: { name: 'Before', secret: 'kept' },
        after: { name: 'After', secret: 'stolen' } }, principal)
      expect(result.reason).to.equal('POLICY_DENIED')
      expect(copies).to.be.greaterThan(0)
      expect(comparisons).to.be.greaterThan(0)
    })

  it('rejects invalid host functions instead of falling back to defaults',
    async () => {
      for (const invalid of [{ copy: null }, { canonical: false },
        { decodeEffects: {} }]) {
        const error = await Starfort.compile(source(), { ...options,
          ...invalid }).catch(error => error)
        expect(error.code).to.equal('INVALID_OPTIONS')
      }
    })

  it('rejects asynchronous primitives without leaving rejected promises',
    async () => {
      const copy = () => Promise.reject(new Error('private copy detail'))
      const invalid = await Starfort.compile(source(), { ...options, copy })
        .catch(error => error)
      expect(invalid.code).to.equal('INVALID_OPTIONS')
      const fort = await Starfort.compile(source(), { ...options,
        resolve: () => ({ id: 'alice', roles: ['member'] }),
        canonical: () => Promise.reject(new Error('private canonical detail')),
      })
      const principal = await fort.principal(null)
      const result = fort.check({ action: 'update', subject: 'Person',
        before: { name: 'Before', ownerId: 'alice' },
        after: { name: 'After', ownerId: 'alice' } }, principal)
      expect(result.allowed).to.equal(false)
      expect(JSON.stringify(result)).not.to.include('private canonical detail')
      await Promise.resolve()
    })

  it('decodes only after signature, historical policy and full source proof',
    async () => {
      const fixture = await peer()
      let calls = 0
      const fort = await receiver(fixture, async effects => {
        calls++
        await Promise.resolve()
        return effects
      })
      const signed = await fixture.sign(fixture.operation(1))
      expect((await fort.verifySigned({ ...signed, proof: {} })).allowed)
        .to.equal(false)
      expect(calls).to.equal(0)
      fixture.records.get(signed.operation.sourceRef).effects[0]
        .after.ownerId = 'forged'
      expect((await fort.verifySigned(signed)).reason)
        .to.equal('UNVERIFIABLE_EFFECTS')
      expect(calls).to.equal(0)
      fixture.records.get(signed.operation.sourceRef).effects[0]
        .after.ownerId = 'alice'
      expect((await fort.verifySigned(signed)).allowed).to.equal(true)
      expect(calls).to.equal(1)
    })

  it('rejects removed, duplicated, malformed or failing decoded effects',
    async () => {
      const fixture = await peer()
      const signed = await fixture.sign(fixture.operation(1))
      for (const decode of [() => [], effects => [...effects, ...effects],
        () => null, () => { throw new Error('private decoder detail') }]) {
        const fort = await receiver(fixture, decode)
        const result = await fort.verifySigned(signed)
        expect(result.allowed).to.equal(false)
        expect(JSON.stringify(result)).not.to.include('private decoder detail')
      }
    })
})
