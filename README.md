# Starfort

[![npm version](https://img.shields.io/npm/v/starfort)](https://www.npmjs.com/package/starfort)
[![npm downloads](https://img.shields.io/npm/dw/starfort)](https://www.npmjs.com/package/starfort)
[![license](https://img.shields.io/npm/l/starfort)](LICENSE)

[Repository](https://github.com/basedwon/starfort) · [Issues](https://github.com/basedwon/starfort/issues) · [Changelog](CHANGELOG.md)

Declarative, deny-first policy and historical authority verification for
local-first applications. Starfort runs the same policy engine in Node.js
and browsers with no runtime dependencies. It separates evaluating a
policy from authenticating an actor and admitting a durable operation.

## Install

```sh
npm install starfort
```

Node 16+ with Web Crypto (inject `require('node:crypto').webcrypto`) or a
modern browser in a secure context. The SDK is CommonJS in Node and ships
standalone ESM and IIFE browser distributions.

## Public API

```js
const Starfort = require('starfort')
const { webcrypto } = require('node:crypto')

async function main() {
  const fort = await Starfort.compile({
    version: 1,
    models: {
      Person: {
        fields: ['name', 'ownerId', 'secret'],
        access: {
          read: { role: 'reader' },
          update: [
            { role: 'owner', fields: ['name'],
              conditions: { ownerId: '$actor.id' } },
          ],
        },
      },
    },
  }, {
    crypto: webcrypto,
    // Demonstration only: replace with your authenticated session provider.
    resolve: context => context.session === 'demo'
      ? { id: 'ada', roles: ['owner'] } : null,
  })
  const principal = await fort.principal({ session: 'demo' })
  const before = { name: 'Ada', ownerId: 'ada', secret: 'unchanged' }
  const request = { action: 'update', subject: 'Person',
    before, after: { ...before, name: 'Ada L.' } }
  console.log(fort.check(request, principal)) // allowed: true
  console.log(fort.can({ ...request,
    after: { ...request.after, secret: 'changed' } }, principal)) // false
  fort.revoke(principal)
  console.log(fort.can(request, principal)) // false
}

main().catch(console.error)
```

`compile` is asynchronous for WebCrypto SHA-256; checks after compilation are synchronous. Alternatively, use `new Starfort(source, options)` followed by `await fort.ready()`. An unready instance denies. Node16 needs injected `require('crypto').webcrypto`; no Node builtins are imported by the library.

- `principal(context)` calls the host's trusted `resolve`, snapshots its portable principal, and returns an opaque, instance-bound capability. Raw `{id, roles}`, `trusted: true`, another instance's token and a failed provider do not authenticate. The host owns capability lifetime: resolve afresh at operation boundaries and use `revoke(token)` to invalidate a previously issued token. There is no ambient session or automatic revocation registry.
- `check(request, token)` returns an immutable, data-redacted decision. Unknown subjects/fields/actions, malformed requests, conflicting target/key/path or mode overrides fail closed. Changed fields are derived from actual images and unioned with declared fields, not replaced by the caller's smaller diff.
- `checkAll(actualEffects, token)` requires a nonempty complete effect set and denies if any effect fails. Hosts derive every source, destination, descendant, relation endpoint, query predicate/sort/projection and cached/history read target from actual state. Starfort cannot discover omitted database operations or prove caller-supplied images by itself.
- `can(request, token)` returns a boolean. `cannot(request, token)` preserves historical `0` on permission, otherwise a denial reason. A rule's optional `reason` is an explicitly public, literal denial message, never a template.
- `await fort.for(context)` returns a resolved ability with `can(action, subject, field)`, `can(action).on(subject).access(field)`, `.fields()`, `cannot(...)` and `has(roleOrRoles)`. Object subjects use `_type`; field discovery and metadata are not a mutation-effect planner. `has([...])` requires all requested roles. No raw CASL object or executable template API is exposed.
- `export()` returns a detached copy of the original source. Compiled source identity and public metadata are immutable.

## Policy forms and semantics

Models accept field-name arrays or descriptor maps, model `access` action blocks, booleans, explicit `rules`, and historical `schema: { post: { read: true, ... } }`. Unqualified model subjects normalize into `models.Name`; qualified subjects remain exact. `prop: { roles, type }` selects safe principal/type property names. Explicit action, subject and role selectors accept strings or nonempty arrays; rule `fields` is a nonempty array. Omit `fields` for the whole effect. Descriptor-level policies use `{ access: { rules: [...] } }` or `config.access`.

A DBed-shaped `{version, access, namespaces}` source supports database → namespace → store → field/key inheritance. Matching explicit denials win; protected scopes without grants deny. Unprotected local schemas work without an identity provider. Missing candidates cannot prove ownership grants, and absent relationship snapshots are not assumed empty.

Conditions support literal JSON equality, `$actor.safe.path`, `$eq/$ne/$in/$nin/$gt/$gte/$lt/$lte/$exists`, and `$and/$or/$not`. No eval, executable interpolation, regex or arbitrary operators. Inherited limits: eight path/operand/condition levels and 128 selectors, clauses or scoped rules; invalid source throws `INVALID_POLICY`.

Resource selectors combine with roles, fields and conditions:

- `keys: ['exact-key']` and `keyPrefix: 'tenant:'` match opaque KV keys.
- `paths: ['/public/**']` matches the canonical path `/public` and its descendants, not `/publicity`. Exact paths are supported. A VFS-typed request rejects relative paths, dot traversal, repeated/trailing separators, backslashes and reserved path characters.
- A collection read can supply `keyPrefix` on the **request** with no point target or before/after images. An unconditional grant must cover that entire prefix; any intersecting deny (including a potential conditional deny or protected declared key) rejects before candidate discovery. Exact-key grants cannot prove a whole unbounded prefix. VFS collection prefixes are `/` or a canonical directory path followed by `/`, conservatively covering the entire subtree; Repo/Series prefixes and malformed domains reject. This is separate from a rule's `keyPrefix` selector.
- Supply `subject`, optional qualified `target`, and/or `key`/`path`; conflicting declarations deny. VFS actions add `write/copy/rename/list/stat` to the accepted DBed action vocabulary. History uses `read` on the real historical target, not an invented `history` grant. A metadata grant does not imply a content grant or permission on another target.

`Starfort.compileScopes(schema, {copy, canonical})` is the synchronous pure host-adapter seam. It exposes `enabled`, `rules(request)`, `allows(request, resolvedActor)` and `explain(...)` using the same matcher as the standalone facade. It does **not** authenticate an actor: the embedding Authorization owner must resolve/verify principals and derive requests before calling it. Custom data primitives accommodate host-owned binary value classes without introducing a DBed dependency. The same synchronous `copy`/`canonical` options are accepted by `compile`/the constructor for request snapshots, field derivation, matching and object-subject abilities. Nonfunctions/thenable results reject rather than silently weakening a rule. Original policy source, principal claims and signing payloads remain strict portable JSON.

## Signed historical authority

`Starfort.operation(payload, {crypto})` returns canonical signing bytes, an immutable operation and `operationRef`. `fort.verifySigned({operation, proof})` requires all three independently trusted callbacks: `verifySignature`, `resolvePolicy`, and `resolveEffects`. Exact historical policy identity, ordered membership, group, frontier and complete source effects must agree. Missing history, conflicts, revocation/expiry, forgery and policy drift deny. An optional trusted `decodeEffects(verifiedEffects)` callback can decode a host's existing typed transport **after** every signature/source/history binding succeeds; it must preserve effect count/order and actual semantics. Historical policies use that host's synchronous data primitives. This does not change v1 signing bytes or allow lossy JSON. See [historical authority](docs/REPLICATION.md) for byte and callback contracts.

This is verification, not consensus, identity issuance, automatic policy settlement, durable admission or replay protection. DBed owns its transaction fence, causal log and duplicate receipts; Levelplane owns at-rest encryption. DBed embeds the same matcher through its typed-value `compileScopes()` adapter. It retains independent grant/source custody and causal admission.


## Browser usage

```js
import Starfort from 'starfort'
const fort = await Starfort.compile({
  models: { Note: { fields: ['title'], access: { read: true } } },
}, { crypto: globalThis.crypto })
```

For bare imports use a browser-aware bundler/import map, or directly import
`dist/starfort.mjs` by URL. Load `dist/starfort.js` as a classic script for
the global `Starfort`:

```html
<script src="https://cdn.jsdelivr.net/npm/starfort@0.1.0/dist/starfort.js"></script>
<script>
  Starfort.compile({
    models: { Note: { fields: ['title'], access: { read: true } } },
  }, { crypto: globalThis.crypto }).then(fort => console.log(fort.policyRef))
</script>
```

## Examples and development

The [policy example](examples/policy.js) demonstrates field permissions,
forged claims and explicit revocation. In a source checkout install the
development dependencies and run `npm test` for the standalone policy,
condition, collection, host-data and historical signature regressions.
See the source checkout's `build/README.md` for the locked browser build.
No CI status is claimed.

[MIT license](LICENSE).
