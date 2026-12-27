// test/integration/standalone-consumer.test.js

const { expect } = require('chai')
const fs = require('fs').promises
const os = require('os')
const path = require('path')
const { spawnSync } = require('child_process')

async function copyTree(source, target) {
  await fs.mkdir(target, { recursive: true })
  for (const entry of await fs.readdir(source, { withFileTypes: true })) {
    const from = path.join(source, entry.name)
    const to = path.join(target, entry.name)
    if (entry.isDirectory()) await copyTree(from, to)
    else await fs.copyFile(from, to)
  }
}

describe('Starfort independent CommonJS consumer', function() {
  it('runs with no DBed, CASL, Levelplane, Buffer or Node builtin imports',
    async () => {
      const root = await fs.mkdtemp(path.join(os.tmpdir(),
        'starfort-consumer-'))
      try {
        const source = path.resolve(__dirname, '../..')
        const target = path.join(root, 'node_modules/starfort')
        await copyTree(path.join(source, 'lib'), path.join(target, 'lib'))
        await fs.copyFile(path.join(source, 'package.json'),
          path.join(target, 'package.json'))
        const script = `
          const { webcrypto } = require('crypto')
          const Module = require('module')
          const load = Module._load
          Module._load = function(id, parent, main) {
            if (id !== 'starfort' && !id.startsWith('.')) {
              throw new Error('Unexpected dependency: ' + id)
            }
            return load.call(this, id, parent, main)
          }
          global.Buffer = undefined
          const Starfort = require('starfort')
          Starfort.compile({ models: { Note: { fields: ['name'], access: {
            update: { role: 'writer' }
          } } } }, { crypto: webcrypto,
            resolve: () => ({ id: 'a', roles: ['writer'] })
          }).then(async fort => {
            const principal = await fort.principal({})
            const request = { action: 'update', subject: 'Note',
              before: { name: 'Before' }, after: { name: 'After' } }
            process.stdout.write(JSON.stringify({
              actual: fort.check(request, principal),
              forged: fort.check(request, { roles: ['writer'] })
            }))
          }).catch(error => { console.error(error); process.exitCode = 1 })
        `
        const result = spawnSync(process.execPath, ['-e', script], {
          cwd: root, env: { ...process.env, NODE_PATH: '' },
          encoding: 'utf8', timeout: 5000,
        })
        expect(result.error).to.equal(undefined)
        expect(result.status, result.stderr).to.equal(0)
        const output = JSON.parse(result.stdout)
        expect(output.actual.allowed).to.equal(true)
        expect(output.forged.reason).to.equal('UNTRUSTED_PRINCIPAL')
      } finally {
        await fs.rm(root, { recursive: true, force: true })
      }
    })
})
