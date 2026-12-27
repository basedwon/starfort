// test/unit/collection-scope.test.js

const { expect } = require('chai')
const { webcrypto } = require('crypto')
const Starfort = require('../..')

async function fixture(rules, type = 'kv') {
  const fort = await Starfort.compile({ models: { 'app.Store': {
    type, fields: ['value'], access: { rules },
  } } }, { crypto: webcrypto, resolve: () => ({ roles: ['reader'] }) })
  const principal = await fort.principal()
  return input => fort.check({ action: 'read', subject: 'app.Store',
    ...input }, principal)
}

const grant = { action: 'read', role: 'reader', keyPrefix: 'public:' }
const deny = { action: 'read', role: 'reader', inverted: true }

describe('Starfort whole collection domains', () => {
  it('requires an unconditional grant covering the entire prefix', async () => {
    const check = await fixture([grant])
    for (const keyPrefix of ['public:', 'public:child']) {
      expect(check({ keyPrefix }).allowed).to.equal(true)
    }
    for (const keyPrefix of ['', 'pub', 'private:', 'publicity:']) {
      expect(check({ keyPrefix }).allowed).to.equal(false)
    }
    const exact = await fixture([{ ...grant, keys: ['public:a'] }])
    expect(exact({ key: 'public:a' }).allowed).to.equal(true)
    expect(exact({ keyPrefix: 'public:a' }).allowed).to.equal(false)
    const conditional = await fixture([{ ...grant,
      conditions: { value: 'known' } }])
    expect(conditional({ keyPrefix: 'public:' }).allowed).to.equal(false)
  })

  it('intersects denies conservatively before discovering any rows',
    async () => {
      for (const selector of [{ keys: ['public:secret'] },
        { keyPrefix: 'public:secret:' }, { keyPrefix: 'pub' },
        { keys: ['public:secret'], conditions: { value: 'hidden' } }]) {
        const check = await fixture([grant, { ...deny, ...selector }])
        expect(check({ keyPrefix: 'public:' }).allowed).to.equal(false)
      }
    })

  it('does not apply disjoint or contradictory selector denies', async () => {
    for (const selector of [{ keys: ['private'] },
      { keyPrefix: 'private:' },
      { keys: ['public:a'], keyPrefix: 'private:' },
      { paths: ['/public/**'], keyPrefix: '/private/' }]) {
      const check = await fixture([grant, { ...deny, ...selector }])
      expect(check({ keyPrefix: 'public:' }).allowed).to.equal(true)
    }
  })

  it('covers canonical VFS subtrees without lookalike paths', async () => {
    const check = await fixture([{ action: 'read', role: 'reader',
      paths: ['/public/**'] }], 'vfs')
    for (const keyPrefix of ['/public/', '/public/deep/']) {
      expect(check({ keyPrefix }).allowed).to.equal(true)
    }
    for (const keyPrefix of ['/', '/publicity/']) {
      expect(check({ keyPrefix }).allowed).to.equal(false)
    }
    const root = await fixture([{ action: 'read', paths: ['/**'] }], 'vfs')
    expect(root({ keyPrefix: '/' }).allowed).to.equal(true)
    expect(root({ keyPrefix: '/public/' }).allowed).to.equal(true)
  })

  it('intersects exact and subtree path denies with the whole VFS range',
    async () => {
      const allow = { action: 'read', paths: ['/public/**'] }
      for (const selector of [{ paths: ['/public/hidden'] },
        { paths: ['/public/hidden/**'] }, { paths: ['/**'] },
        { paths: ['/public/**'], keyPrefix: '/public/hidden' }]) {
        const check = await fixture([allow, { ...deny, ...selector }], 'vfs')
        expect(check({ keyPrefix: '/public/' }).allowed).to.equal(false)
      }
      for (const paths of ['/publicity/**', '/private/**', '/public']) {
        const check = await fixture([allow, { ...deny, paths }], 'vfs')
        expect(check({ keyPrefix: '/public/' }).allowed).to.equal(true)
      }
    })

  it('rejects malformed domains, point/domain mixtures and forged row images',
    async () => {
      const check = await fixture([grant])
      for (const input of [{ keyPrefix: 3 }, { keyPrefix: null },
        { keyPrefix: 'public:', key: 'public:a' },
        { keyPrefix: 'public:', before: { value: 'known' } },
        { keyPrefix: 'public:', action: 'set' }]) {
        expect(check(input).allowed).to.equal(false)
      }
      const repo = await fixture([{ action: 'read' }], 'repo')
      expect(repo({ keyPrefix: '' }).allowed).to.equal(false)
      const files = await fixture([{ action: 'read' }], 'vfs')
      for (const keyPrefix of ['', '/public', '/public/../private/',
        '/public//', '/public/./', 'relative/', '/a\\b/']) {
        expect(files({ keyPrefix }).allowed).to.equal(false)
      }
    })

  it('checks declared KV keys only within the requested domain', () => {
    const policy = Starfort.compileScopes({ namespaces: { app: { stores: {
      Store: { type: 'kv', keys: {
        private: { access: { rules: [] } },
      } },
    } } } })
    const request = { action: 'read', mode: 'read', subject: 'app.Store',
      target: 'app.Store', before: null, after: null, fields: ['value'] }
    expect(policy.allows(request, null)).to.equal(false)
    expect(policy.allows({ ...request, keyPrefix: 'public:' }, null))
      .to.equal(true)
    expect(policy.allows({ ...request, keyPrefix: 'priv' }, null))
      .to.equal(false)
  })
})
