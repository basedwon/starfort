# Starfort

[![npm version](https://img.shields.io/npm/v/starfort)](https://www.npmjs.com/package/starfort) [![npm downloads](https://img.shields.io/npm/dw/starfort)](https://www.npmjs.com/package/starfort) [![MIT license](https://img.shields.io/npm/l/starfort)](https://github.com/basedwon/starfort/blob/master/LICENSE)

[GitHub](https://github.com/basedwon/starfort) · [npm](https://www.npmjs.com/package/starfort) · [Changelog](https://github.com/basedwon/starfort/blob/master/CHANGELOG.md)

**Keep access rules out of scattered application code.**

Starfort is a JavaScript policy engine for deciding who may read or change data. Describe roles, fields, resources and conditions in a declarative policy, then evaluate requests against a principal resolved by your application.

Run the same policy in a Node.js service, a browser application or a local-first database. Starfort is dependency-free and separates authentication from authorization: your application establishes who a user is, and Starfort decides what that identity may do.

## What you can build

- Role-based access to records, with permission down to individual fields.
- Ownership rules such as “a person may edit only their own profile.”
- Key and path permissions for local databases and file-like resources.
- Authorization for a complete set of changes, with explicit denials taking precedence.
- Verification of historical signed operations against their original policy.

## Get started

```sh
npm install starfort
```

This example lets an owner edit a name, but not the record's secret field.

```js
const Starfort = require('starfort')
const { webcrypto } = require('node:crypto')

async function main() {
  const fort = await Starfort.compile({
    models: {
      Person: {
        fields: ['name', 'ownerId', 'secret'],
        access: {
          update: {
            role: 'owner',
            fields: ['name'],
            conditions: { ownerId: '$actor.id' }
          }
        }
      }
    }
  }, {
    crypto: webcrypto,
    // Demo resolver; use your authenticated session in an application.
    resolve: context => context.session === 'demo'
      ? { id: 'ada', roles: ['owner'] }
      : null
  })

  const principal = await fort.principal({ session: 'demo' })
  const before = { name: 'Ada', ownerId: 'ada', secret: 'private' }
  const request = {
    action: 'update',
    subject: 'Person',
    before,
    after: { ...before, name: 'Ada L.' }
  }

  console.log(fort.can(request, principal)) // true
  console.log(fort.can({
    ...request,
    after: { ...request.after, secret: 'changed' }
  }, principal)) // false

  fort.revoke(principal)
  console.log(fort.can(request, principal)) // false
}

main().catch(console.error)
```

Starfort derives changed fields from the before and after images. Hiding a forbidden field from a caller-supplied field list cannot grant access to it. The host must supply the actual images and all effects of the operation.

## In the browser

With a browser-aware bundler or an import map:

```js
import Starfort from 'starfort'

const fort = await Starfort.compile({
  models: { Note: { fields: ['title'], access: { read: true } } }
}, { crypto: globalThis.crypto })
console.log(fort.policyRef)
```

Or use a standalone script:

```html
<script src="https://cdn.jsdelivr.net/npm/starfort@0.1.1/dist/starfort.js"></script>
<script>
  Starfort.compile({
    models: { Note: { fields: ['title'], access: { read: true } } }
  }, { crypto: globalThis.crypto }).then(fort =>
    console.log(fort.policyRef))
</script>
```

A standalone [ES module](https://cdn.jsdelivr.net/npm/starfort@0.1.1/dist/starfort.mjs) is also available.

## API at a glance

| API | Purpose |
| --- | --- |
| `Starfort.compile(policy, options)` | Compile a policy and assign it a stable identity. |
| `fort.principal(context)` | Resolve an authenticated principal into an opaque capability. |
| `fort.can(request, principal)` | Check whether a request is allowed. |
| `fort.check(request, principal)` | Return a structured decision. |
| `fort.checkAll(effects, principal)` | Check every effect of a complete operation. |
| `fort.revoke(principal)` | Invalidate a previously issued capability. |
| `fort.verifySigned({ operation, proof })` | Verify a historical operation using trusted host resolvers. |

The [policy and API reference](https://github.com/basedwon/starfort/blob/master/docs/API.md) covers rule forms, conditions, field selectors, paths, collection reads and host adapters. See the [historical authority guide](https://github.com/basedwon/starfort/blob/master/docs/REPLICATION.md) and [runnable policy example](https://github.com/basedwon/starfort/blob/master/examples/policy.js).

## Compatibility and limits

Node.js 16+ with Web Crypto injection, or a modern browser in a secure context. Policy checks are synchronous once compilation and principal resolution complete.

Starfort does not authenticate users by itself, issue identities, enforce storage transactions or provide consensus and replay protection. Your application owns the trusted identity resolver, complete operation effects, capability lifetime and enforcement. A raw object claiming roles is not an authenticated principal.

The source checkout provides `npm test` and [browser build instructions](https://github.com/basedwon/starfort/blob/master/build/README.md).

## Related projects

Starfort works independently of any database. DBed embeds its policy matcher to evaluate database access.

| Library | Purpose | Links |
| --- | --- | --- |
| DBed | Local database with schema-based authorization | [GitHub](https://github.com/basedwon/dbed) · [npm](https://www.npmjs.com/package/dbed) |
| Levelplane | Persistent ordered key/value storage | [GitHub](https://github.com/basedwon/levelplane) · [npm](https://www.npmjs.com/package/levelplane) |
| Mosdif | Portable text and object patches | [GitHub](https://github.com/basedwon/mosdif) · [npm](https://www.npmjs.com/package/mosdif) |

MIT licensed.
