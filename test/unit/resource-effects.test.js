// test/unit/resource-effects.test.js

const { expect } = require('chai')
const { webcrypto } = require('crypto')
const Starfort = require('../..')

async function fixture() {
  const fort = await Starfort.compile({ version: 1, models: {
    'app.Settings': { type: 'kv', access: {
      set: [{ role: 'writer', keys: ['safe'] },
        { role: 'writer', keyPrefix: 'tenant:' }],
      read: { role: 'writer', keyPrefix: 'tenant:' },
    } },
    'app.Files': { type: 'vfs', fields: ['path', 'content'], access: {
      write: { role: 'writer', paths: ['/public/**'] },
      delete: { role: 'writer', paths: ['/public/**'] },
      read: { role: 'writer', paths: ['/public/**'] },
    } },
  } }, { crypto: webcrypto, resolve: context =>
    context?.session === 'writer' ? { id: 'a', roles: ['writer'] } : null })
  return { fort, principal: await fort.principal({ session: 'writer' }) }
}

function write(path) {
  return { action: 'write', subject: 'app.Files', path,
    before: { path, content: 'before' }, after: { path, content: 'after' } }
}

describe('Starfort key/path and complete-effect contracts', function() {
  it('matches exact KV keys and opaque prefixes without sibling grants',
    async () => {
      const { fort, principal } = await fixture()
      const request = { action: 'set', subject: 'app.Settings',
        before: null, after: { value: 1 } }
      for (const key of ['safe', 'tenant:a', 'tenant:b']) {
        expect(fort.can({ ...request, key }, principal)).to.equal(true)
      }
      for (const key of ['unsafe', 'tenant', 'other:a']) {
        expect(fort.can({ ...request, key }, principal)).to.equal(false)
      }
      expect(fort.can({ action: 'read', subject: 'app.Settings' }, principal))
        .to.equal(false)
    })

  it('matches canonical VFS subtrees, not lookalike paths', async () => {
    const { fort, principal } = await fixture()
    for (const path of ['/public', '/public/a', '/public/deep/a']) {
      expect(fort.can(write(path), principal)).to.equal(true)
    }
    for (const path of ['/publicity/a', '/private/a', '/public/../private/a',
      '/public//a', '/public/./a', '/public/a/', 'public/a']) {
      expect(fort.can(write(path), principal)).to.equal(false)
    }
  })

  it('does not accept a target from another subject', async () => {
    const { fort, principal } = await fixture()
    const request = { ...write('/public/a'), target: 'app.Settings:safe' }
    expect(fort.can(request, principal)).to.equal(false)
    expect(fort.can({ ...write('/private/a'), target: 'app.Files:/public/a' },
      principal)).to.equal(false)
  })

  it('checks every source/destination effect of a move/copy',
    async () => {
      const { fort, principal } = await fixture()
      const remove = { ...write('/public/source'), action: 'delete',
      after: null }
      expect(fort.checkAll([remove, write('/public/destination')], principal)
        .allowed).to.equal(true)
      expect(fort.checkAll([remove, write('/private/destination')], principal)
        .allowed).to.equal(false)
      expect(fort.checkAll([], principal).allowed).to.equal(false)
    })

  it('rejects unknown fields and caller field-list shape errors', async () => {
    const { fort, principal } = await fixture()
    expect(fort.can({ ...write('/public/a'), fields: 'content' }, principal))
      .to.equal(false)
    expect(fort.can({ ...write('/public/a'), fields: ['unknown'] }, principal))
      .to.equal(false)
  })

  for (const path of ['/public/../secret/**', '/public//a', 'relative/**']) {
    it(`rejects invalid path selector ${path}`, async () => {
      const result = await Starfort.compile({ models: { Files: {
        access: { read: { paths: [path] } },
      } } }, { crypto: webcrypto }).catch(error => error)
      expect(result.code).to.equal('INVALID_POLICY')
    })
  }

  it('supports standalone unprotected local use without an identity registry',
    async () => {
      const fort = await Starfort.compile({ models: { Local: {
        fields: ['value'],
      } } }, { crypto: webcrypto })
      expect(fort.can({ action: 'read', subject: 'Local' })).to.equal(true)
      expect(fort.can({ action: 'read', subject: 'Unknown' })).to.equal(false)
    })
})
