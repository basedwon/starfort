// test/unit/scoped-parity.test.js

const { expect } = require('chai')
const { webcrypto } = require('crypto')
const Starfort = require('../..')
const packet = require('../fixtures/policy-parity.json')

describe('Starfort accepted DBed policy fixture parity', function() {
  for (const fixture of packet.cases) {
    it(fixture.name, async () => {
      const fort = await Starfort.compile(packet.source, { crypto: webcrypto,
        resolve: () => fixture.actor })
      const principal = await fort.principal({})
      expect(fort.check(fixture.request, principal).allowed)
        .to.equal(fixture.allowed)
      // Pure host adapter uses the same matcher, after host authentication.
      const scoped = Starfort.compileScopes(packet.source)
      expect(scoped.allows({ ...fixture.request, after:
        fixture.request.after || null, mode: fixture.request.action === 'read'
          ? 'read' : 'write' }, fixture.actor)).to.equal(fixture.allowed)
    })
  }

  it('does not trust caller authorization flags', async () => {
    const fort = await Starfort.compile(packet.source, { crypto: webcrypto,
      resolve: () => ({ id: 'stranger', roles: ['stranger'] }) })
    const principal = await fort.principal({})
    const request = packet.cases[0].request
    expect(fort.check({ ...request, authorized: true }, principal).allowed)
      .to.equal(false)
  })
})
