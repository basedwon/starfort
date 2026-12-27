// test/integration/signed-authority.test.js

const { expect } = require('chai')
const crypto = require('crypto')
const Starfort = require('../..')
const { peer, source } = require('../fakes/group-peer')

const options = { crypto: crypto.webcrypto }

describe('Starfort verified historical group authority', function() {
  it('pins canonical domain bytes and operation identities', async () => {
    const fixture = await peer()
    const operation = fixture.operation(1)
    const prepared = await Starfort.operation(operation, options)
    const expected = 'starfort.operation.v1\n' + JSON.stringify({
      effects: [{ action: 'update', after: { name: 'After', ownerId: 'alice' },
        before: { name: 'Before', ownerId: 'alice' }, fields: ['name'],
        subject: 'Person' }],
      frontier: { writer: 1 }, group: 'g', policyRef: operation.policyRef,
      policyVersion: 1, sourceRef: operation.sourceRef, version: 1,
    })
    expect(new TextDecoder().decode(prepared.bytes)).to.equal(expected)
    expect(prepared.operationRef).to.equal('sha256:' +
      crypto.createHash('sha256').update(expected).digest('hex'))
    const reordered = Object.fromEntries(Object.entries(operation).reverse())
    expect((await Starfort.operation(reordered, options)).operationRef)
      .to.equal(prepared.operationRef)
    expect(Object.isFrozen(prepared.operation.effects[0].after)).to.equal(true)
  })

  it('agrees across peers under retained historical policy', async () => {
    const a = await peer()
    const b = await peer()
    const signed = await a.sign(a.operation(1))
    expect(a.receiver.policyVersion).to.equal(2)
    const first = await a.receiver.verifySigned(signed)
    const second = await b.receiver.verifySigned(signed)
    expect(first.allowed).to.equal(true)
    expect(second).to.deep.equal(first)
    expect(first.policyVersion).to.equal(1)
    expect(first.policyRef).to.equal(a.original.policyRef)
    expect(Object.isFrozen(first)).to.equal(true)
    // Deterministic verification, not host admission/deduplication.
    expect(await b.receiver.verifySigned(signed)).to.deep.equal(first)
  })

  it('rejects a one-byte signature mutation and unknown signing identity',
    async () => {
      const fixture = await peer()
      const signed = await fixture.sign(fixture.operation(1))
      const bytes = Buffer.from(signed.proof.signature, 'hex')
      bytes[0] ^= 1
      expect((await fixture.receiver.verifySigned({ ...signed, proof: {
        ...signed.proof, signature: bytes.toString('hex'),
      } })).reason).to.equal('INVALID_SIGNATURE')
      expect((await fixture.receiver.verifySigned({ ...signed, proof: {
        ...signed.proof, key: 'forged',
      } })).allowed).to.equal(false)
    })

  it('rejects mutation of signed action, effects, group and causal frontier',
    async () => {
      const fixture = await peer()
      const signed = await fixture.sign(fixture.operation(1))
      for (const mutate of [
        operation => { operation.effects[0].action = 'delete' },
        operation => { operation.effects[0].after.name = 'forged' },
        operation => { operation.group = 'other' },
        operation => { operation.frontier.writer = 2 },
      ]) {
        const operation = fixture.operation(1)
        mutate(operation)
        expect((await fixture.receiver.verifySigned({ operation,
          proof: signed.proof })).reason).to.equal('INVALID_SIGNATURE')
      }
    })

  it('denies revoked/expired membership at its effective ordered frontier',
    async () => {
      const fixture = await peer()
      for (const sequence of [2, 5]) {
        const signed = await fixture.sign(fixture.operation(sequence))
        expect((await fixture.receiver.verifySigned(signed)).reason)
          .to.equal('POLICY_DENIED')
      }
      expect((await fixture.receiver.verifySigned(
        await fixture.sign(fixture.operation(1)))).allowed).to.equal(true)
    })

  it('does not replace unresolved concurrent amendments with current policy',
    async () => {
      const fixture = await peer()
      const signed = await fixture.sign(fixture.operation(3))
      expect((await fixture.receiver.verifySigned(signed)).reason)
        .to.equal('UNVERIFIABLE_ORDER')
      fixture.order(3)
      expect((await fixture.receiver.verifySigned(signed)).allowed)
        .to.equal(true)
    })

  it('rejects forged role grants and policy amendments',
    async () => {
      for (const mutate of [
        record => { record.roles = ['member', 'admin'] },
        record => { record.status = 'ordered' },
        record => { record.policyVersion = 99 },
      ]) {
        const fixture = await peer()
        const sequence = 3
        mutate(fixture.membership.get(sequence))
        const signed = await fixture.sign(fixture.operation(sequence))
        expect((await fixture.receiver.verifySigned(signed)).reason)
          .to.equal('UNVERIFIABLE_ORDER')
      }
    })

  it('does not borrow current policy when historical evidence is lost',
    async () => {
      const fixture = await peer()
      const signed = await fixture.sign(fixture.operation(1))
      fixture.policies.delete(fixture.original.policyRef)
      expect((await fixture.receiver.verifySigned(signed)).reason)
        .to.equal('UNVERIFIABLE_ORDER')
    })

  it('rejects policy drift, foreign groups and missing version/frontier',
    async () => {
      const fixture = await peer()
      for (const mutate of [
        operation => { operation.policyVersion = 2 },
        operation => { operation.policyRef = fixture.current.policyRef },
        operation => { operation.group = 'other' },
        operation => { operation.frontier.writer = 99 },
      ]) {
        const operation = fixture.operation(1)
        mutate(operation)
        const result = await fixture.receiver.verifySigned(
          await fixture.sign(operation))
        expect(result.allowed).to.equal(false)
      }
      const operation = fixture.operation(1)
      delete operation.policyVersion
      expect((await Starfort.operation(operation, options)
        .catch(error => error)).code).to.equal('INVALID_SIGNED_OPERATION')
      expect((await fixture.receiver.verifySigned({ operation, proof: {} }))
        .allowed).to.equal(false)
    })

  it('enforces the selected later policy rather than older grants',
    async () => {
      const fixture = await peer()
      expect((await fixture.receiver.verifySigned(
        await fixture.sign(fixture.operation(4)))).reason)
        .to.equal('POLICY_DENIED')
    })

  it('rejects signed incomplete effects from a genuine member',
    async () => {
      const fixture = await peer()
      const operation = fixture.operation(1)
      const source = fixture.records.get(operation.sourceRef)
      source.effects.push({ ...source.effects[0],
        subject: 'ProtectedDestination' })
      const signed = await fixture.sign(operation)
      expect((await fixture.receiver.verifySigned(signed)).reason)
        .to.equal('UNVERIFIABLE_EFFECTS')
    })

  it('binds source proof to policy, group, frontier and actual data',
    async () => {
      for (const field of ['policyRef', 'group', 'frontier', 'effects']) {
        const fixture = await peer()
        const operation = fixture.operation(1)
        const record = fixture.records.get(operation.sourceRef)
        if (field === 'effects') record.effects[0].before.ownerId = 'other'
        else if (field === 'frontier') record.frontier = { writer: 99 }
        else record[field] = 'unrelated'
        const result = await fixture.receiver.verifySigned(
          await fixture.sign(operation))
        expect(result.reason).to.equal('UNVERIFIABLE_EFFECTS')
      }
    })

  it('pins historical policy/principal across asynchronous source proof work',
    async () => {
      const fixture = await peer()
      for (const sequence of [1, 4]) {
        const operation = fixture.operation(sequence)
        const selected = sequence === 1 ? fixture.original : fixture.current
        const replacement = sequence === 1 ? fixture.current : fixture.original
        const historical = { status: 'ordered', group: 'g',
          frontier: operation.frontier, policy: selected,
          actor: { id: 'alice', roles: ['member'] } }
        const receiver = await Starfort.compile(source(2), { ...options,
          verifySignature: fixture.verifySignature,
          resolvePolicy: () => historical,
          resolveEffects: async () => {
            historical.policy = replacement
            historical.actor.roles.length = 0
            return fixture.records.get(operation.sourceRef)
          },
        })
        const signed = await fixture.sign(operation)
        const result = await receiver.verifySigned(signed)
        expect(result.allowed).to.equal(sequence === 1)
        expect(result.policyRef).to.equal(selected.policyRef)
      }
    })

  it('denies missing independent verification providers', async () => {
    const fixture = await peer()
    const fort = await Starfort.compile(source(), options)
    expect((await fort.verifySigned(await fixture.sign(fixture.operation(1))))
      .reason).to.equal('VERIFIERS_REQUIRED')
  })
})
