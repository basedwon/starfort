// build/build-browser.cjs

const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { builtinModules } = require('node:module')
const mkdir = p => fs.mkdirSync(p, { recursive: true })

async function bundle(dir, name, global, load = require) {
  const { rollup } = load('rollup')
  const commonjs = load('@rollup/plugin-commonjs')
  const { nodeResolve } = load('@rollup/plugin-node-resolve')
  if (name === 'dbed') {
    for (const [dependency, version] of Object.entries({
      levelplane: '0.2.0', mosdif: '0.1.0', starfort: '0.1.0',
    })) {
      const entry = require.resolve(dependency+'/package.json', { paths: [dir] })
      assert.equal(require(entry).version, version, 'Runtime build input mismatch')
    }
  }
  const title = name === 'dbed'
    ? 'DBed and bundled Mosdif and Starfort' : global
  const license = fs.readFileSync(path.join(dir, 'LICENSE'), 'utf8').trim()
  const banner = '/*! '+title+' (MIT)\n'+license+'\n*/'
  const pkg = require(path.join(dir, 'package.json'))
  const builtins = new Set(builtinModules.map(n => n.replace(/^node:/, '')))
  let cycles = 0
  const graph = await rollup({
    input: path.join(dir, pkg.main),
    plugins: [{ name: 'reject-node',
      resolveId(id) {
        assert(!builtins.has(id.replace(/^node:/, '')), 'Native import: '+id)
        return null
      } }, nodeResolve({ browser: true, preferBuiltins: false,
      exportConditions: ['browser'] }), commonjs({ requireReturnsDefault: 'auto' })],
    onwarn(w) {
      if (w.code === 'CIRCULAR_DEPENDENCY' && name === 'dbed') {
        cycles++
        return
      }
      throw Error(w.code+': '+w.message)
    },
  })
  mkdir(path.join(dir, 'dist'))
  try {
    for (const [format, ext] of [['es', 'mjs'], ['iife', 'js']]) {
      const result = await graph.generate({ format, name: global, exports: 'default', banner })
      assert.equal(result.output.length, 1)
      const item = result.output[0]
      assert.deepEqual(item.imports, [])
      assert.deepEqual(item.dynamicImports, [])
      fs.writeFileSync(path.join(dir, 'dist', name+'.'+ext), item.code)
    }
  } finally {
    await graph.close()
  }
  return cycles
}

if (require.main === module) {
  const dir = path.resolve(__dirname, '..')
  const name = require(path.join(dir, 'package.json')).name
  const globals = { mosdif: 'Mosdif', starfort: 'Starfort', dbed: 'Dbed' }
  assert(globals[name], 'Unsupported release package')
  bundle(dir, name, globals[name]).catch(error => {
    console.error(error)
    process.exitCode = 1
  })
}

module.exports = bundle
