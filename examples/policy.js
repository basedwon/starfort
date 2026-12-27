// examples/policy.js

const assert = require('node:assert/strict')
const { webcrypto } = require('node:crypto')
const Starfort = require('..')

async function main() {
  const fort = await Starfort.compile({ version: 1, models: { Person: {
    fields: ['name', 'ownerId', 'secret'],
    access: { update: { role: 'owner', fields: ['name'],
      conditions: { ownerId: '$actor.id' } } },
  } } }, {
    crypto: webcrypto,
    resolve: context => context.session === 'demo'
      ? { id: 'ada', roles: ['owner'] } : null,
  })
  const token = await fort.principal({ session: 'demo' })
  const before = { name: 'Ada', ownerId: 'ada', secret: 'unchanged' }
  const request = { action: 'update', subject: 'Person',
    before, after: { ...before, name: 'Ada L.' } }
  assert(fort.can(request, token))
  assert(!fort.can({ ...request,
    after: { ...request.after, secret: 'changed' } }, token))
  assert(!fort.can(request, { id: 'ada', roles: ['owner'] }))
  assert(fort.revoke(token))
  assert(!fort.can(request, token))
  console.log('Policy identity, field authorization and revocation verified',
    fort.policyRef)
}

main().catch(error => {
  console.error(error)
  process.exitCode = 1
})
