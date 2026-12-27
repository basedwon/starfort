// lib/Authority.js

const { copy, canonical, freeze, fail, digest } = require('./Data')

function denied(reason) {
  return Object.freeze({ allowed: false, reason })
}

function frontier(value) {
  return value && !Array.isArray(value) && typeof value === 'object' &&
    Object.entries(value).every(([writer, sequence]) => writer.length &&
      Number.isSafeInteger(sequence) && sequence >= 0)
}

class Authority {
  static async prepare(input, options = {}) {
    const operation = copy(input)
    const required = ['version', 'group', 'policyRef', 'policyVersion',
      'frontier', 'sourceRef', 'effects']
    if (!operation || typeof operation !== 'object' ||
      Object.keys(operation).sort().join(',') !== required.sort().join(',') ||
      operation.version !== 1 || typeof operation.group !== 'string' ||
      !operation.group.length || !frontier(operation.frontier) ||
      !/^sha256:[a-f0-9]{64}$/.test(operation.policyRef) ||
      !/^sha256:[a-f0-9]{64}$/.test(operation.sourceRef) ||
      !Number.isSafeInteger(operation.policyVersion) ||
      operation.policyVersion < 1 || !Array.isArray(operation.effects) ||
      !operation.effects.length) throw fail('INVALID_SIGNED_OPERATION')
    const signed = await digest('operation', operation, options.crypto)
    return Object.freeze({ operation: freeze(operation), bytes: signed.bytes,
      operationRef: signed.ref })
  }
  static async verify(input, options, evaluate) {
    try {
      const signed = await this.prepare(input.operation, options)
      const { operation } = signed
      const { verifySignature, resolvePolicy, resolveEffects } = options
      if (!verifySignature || !resolvePolicy || !resolveEffects) {
        return denied('VERIFIERS_REQUIRED')
      }
      // No actor/role claim from the operation is accepted as identity.
      const identity = await verifySignature({ bytes: signed.bytes,
        operationRef: signed.operationRef, proof: input.proof })
      if (!identity || typeof identity.id !== 'string' || !identity.id) {
        return denied('INVALID_SIGNATURE')
      }
      const historical = await resolvePolicy({ operation: copy(operation),
        identity: copy(identity), operationRef: signed.operationRef })
      if (!historical || historical.status !== 'ordered' ||
        historical.group !== operation.group ||
        historical.actor?.id !== identity.id ||
        historical.policy?.policyRef !== operation.policyRef ||
        historical.policy?.policyVersion !== operation.policyVersion ||
        canonical(historical.frontier) !== canonical(operation.frontier)) {
        return denied('UNVERIFIABLE_ORDER')
      }
      const policy = historical.policy
      const actor = copy(historical.actor)
      const source = await resolveEffects({ operation: copy(operation),
        identity: copy(identity), operationRef: signed.operationRef })
      const effects = source ? copy(source.effects) : null
      if (!source || source.sourceRef !== operation.sourceRef ||
        source.group !== operation.group ||
        source.policyRef !== operation.policyRef ||
        source.policyVersion !== operation.policyVersion ||
        canonical(source.frontier) !== canonical(operation.frontier) ||
        canonical(effects) !== canonical(operation.effects)) {
        return denied('UNVERIFIABLE_EFFECTS')
      }
      const result = await evaluate({ policy, actor, effects })
      return Object.freeze({ ...result, operationRef: signed.operationRef })
    } catch (error) {
      return denied('UNVERIFIABLE_OPERATION')
    }
  }
}

module.exports = Authority
