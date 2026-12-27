// test/fakes/group-peer.js

const crypto = require('crypto')
const Starfort = require('../..')

// Public RFC 8032 test-vector seed, never a real credential.
const seed = '9d61b19deffd5a60ba844af492ec2cc44' +
  '4449c5697b326919703bac031cae7f60'
const privateKey = crypto.createPrivateKey({ format: 'der', type: 'pkcs8',
  key: Buffer.from('302e020100300506032b657004220420' + seed, 'hex') })
const publicKey = crypto.createPublicKey(privateKey)
const governor = crypto.createPrivateKey({ format: 'der', type: 'pkcs8',
  key: Buffer.from('302e020100300506032b657004220420' +
    '4ccd089b28ff96da9db6c346ec114e0f5' +
    'b8a319f35aba624da8cf6ed4fb8a6fb', 'hex') })
const governorKey = crypto.createPublicKey(governor)

function grantBytes(record) {
  const { proof, ...payload } = record
  return Buffer.from('fixture.group-policy.v1\n' + JSON.stringify(payload))
}

function certify(record) {
  record.proof = crypto.sign(null, grantBytes(record), governor).toString('hex')
  return record
}

function source(version = 1) {
  return { version, models: { Person: { fields: ['name', 'ownerId'],
    access: { update: version === 1 ? { role: 'member',
      fields: ['name'], conditions: { ownerId: '$actor.id' } } : false },
  } } }
}

const effects = [{ action: 'update', subject: 'Person', fields: ['name'],
  before: { name: 'Before', ownerId: 'alice' },
  after: { name: 'After', ownerId: 'alice' } }]

async function peer() {
  const options = { crypto: crypto.webcrypto }
  const original = await Starfort.compile(source(), options)
  const current = await Starfort.compile(source(2), options)
  const policies = new Map([[original.policyRef, original],
    [current.policyRef, current]])
  const membership = new Map()
  const records = new Map()
  const operations = new Map()
  for (const sequence of [1, 2, 3, 4, 5]) {
    const policy = sequence === 4 ? current : original
    const record = { version: 1, group: 'g', policyRef: policy.policyRef,
      policyVersion: policy.policyVersion, frontier: { writer: sequence },
      effects: JSON.parse(JSON.stringify(effects)) }
    membership.set(sequence, certify({ group: 'g',
      status: sequence === 3 ? 'conflict' : 'ordered',
      frontier: record.frontier, policyRef: policy.policyRef,
      policyVersion: policy.policyVersion, id: 'alice',
      roles: sequence === 2 ? [] : ['member'],
      expiresAfter: sequence === 5 ? 4 : 100,
    }))
    const sourceRef = 'sha256:' + crypto.createHash('sha256')
      .update(JSON.stringify(record)).digest('hex')
    records.set(sourceRef, { ...record, sourceRef })
    operations.set(sequence, { ...record, sourceRef })
  }
  const providers = { ...options,
    verifySignature: input => {
      const proof = input.proof
      if (proof?.key !== 'alice' ||
        !/^[a-f0-9]{128}$/.test(proof.signature || '')) return null
      return crypto.verify(null, input.bytes, publicKey,
        Buffer.from(proof.signature, 'hex')) ? { id: 'alice' } : null
    },
    resolvePolicy: input => {
      const operation = input.operation
      if (Object.keys(operation.frontier).join(',') !== 'writer') return null
      const member = membership.get(operation.frontier.writer)
      if (!member || member.id !== input.identity.id ||
        !crypto.verify(null, grantBytes(member), governorKey,
          Buffer.from(member.proof || '', 'hex'))) return null
      return { status: member.status, group: member.group,
        frontier: member.frontier, policy: policies.get(member.policyRef),
        actor: { id: member.id, roles: operation.frontier.writer >
          member.expiresAfter ? [] : member.roles } }
    },
    resolveEffects: input => records.get(input.operation.sourceRef),
  }
  const receiver = await Starfort.compile(source(2), providers)
  return { receiver, original, current, policies, membership, records,
    verifySignature: providers.verifySignature,
    order: sequence => {
      const record = membership.get(sequence)
      record.status = 'ordered'
      certify(record)
    },
    operation: sequence => JSON.parse(JSON.stringify(operations.get(sequence))),
    sign: async operation => {
      const prepared = await Starfort.operation(operation, options)
      const signature = crypto.sign(null, prepared.bytes, privateKey)
      return { operation: prepared.operation, proof: { key: 'alice',
        signature: signature.toString('hex') } }
    },
  }
}

module.exports = { peer, source }
