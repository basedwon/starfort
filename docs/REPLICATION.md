# Signed historical authority — v1 contract

Starfort verifies an exact historical authorization claim using independently injected evidence owners. It does not issue identities, retain membership, discover history, order concurrent amendments, admit writes or provide replay protection. A signature is authorship evidence, never authorization alone.

## Canonical bytes

Portable JSON only: null, booleans, strings, finite numbers except negative zero, dense arrays, and enumerable own data properties on plain/null-prototype objects. Reject undefined, functions, symbols, accessors, exotic prototypes, extended/sparse arrays and cycles rather than dropping them. Object keys sort with JavaScript's default string ordering; arrays retain order; scalar/key spelling uses `JSON.stringify`. There is no Unicode normalization or type coercion.

- Policy bytes: UTF-8 `starfort.policy.v1\n` followed by canonical **original source** JSON.
- Operation bytes: UTF-8 `starfort.operation.v1\n` followed by canonical operation JSON.
- Both references: `sha256:` plus exactly 64 lowercase hexadecimal SHA-256 digits.

WebCrypto `subtle.digest('SHA-256', bytes)` is injected or supplied by `globalThis.crypto`. Changing domain bytes or canonical spelling requires a new codec version. A missing source version means policy version 1 but does not rewrite the original source; explicit and implicit defaults may therefore have different source identities.

## Operation and signing

```js
const prepared = await Starfort.operation({
  version: 1,
  group: 'group-id',
  policyRef: retainedPolicy.policyRef,
  policyVersion: retainedPolicy.policyVersion,
  frontier: { writer: 7 },
  sourceRef: independentlyVerifiedRecordRef,
  effects: completeActualEffects,
}, { crypto })

const proof = await signingProvider.sign(prepared.bytes)
const result = await receiver.verifySigned({
  operation: prepared.operation,
  proof,
})
```

Exactly those seven operation keys are permitted. Versions are positive safe integers (`version` must be 1); frontier is a plain writer→nonnegative-safe-integer map; group is nonempty; sourceRef has the same strict SHA-256 reference syntax; effects is a nonempty portable array. `operationRef` hashes the complete domain-separated operation, not the proof. The source reference is opaque to Starfort: its database owner must verify its bytes/identity independently. Operation and effects are frozen snapshots; returned signing bytes are caller-owned and do not grant authority.

## Host-owned typed effects

Signing source/operations and principal claims remain strict portable JSON. A host may encode each actual typed request through an existing, unambiguous binary codec and put its octets in the portable `effects` array. The same seven v1 keys, canonical bytes, domain prefixes and hashes are unchanged; this is not a second signing codec or an at-rest cipher.

Compile historical and receiving policies with the same trusted synchronous `copy`/`canonical` primitives used by `compileScopes`. They preserve host-owned request types through snapshots, actual changed-field derivation, matching and object-subject abilities. Policy source identities still hash the original portable source, never callback code. These are explicit embedding trust boundaries: they must preserve ordinary portable semantics, not erase fields or coerce binary into `{}`. Nonfunctions/thenable results reject; asynchronous decoding is a separate seam.

Optional `decodeEffects(verifiedEffects)` runs only after signature, governing policy/principal and independently derived encoded source effects are pinned and matched. It receives a detached portable snapshot, may be asynchronous and must return exactly one actual request per encoded effect, in order. Changed effect count, malformed requests or decoder failure deny. Equal cardinality alone does not prove faithful decoding; the trusted codec must preserve the actual one-to-one semantics. The historical fort's data primitives then feed the same ordinary matcher. A missing decoder does not magically understand an encoded request. Decoder code/codec version/configuration are host-owned trusted interpretation, not a claim supplied by the signer; authenticate and validate the exact codec before returning requests.

DBed's consumer proof uses its existing public `sync.encode/decode` binary transport (canonical DBVC v1), strict octets and the canonical record identity, with no private byte-class peeking or new persistence codec. Bytes/Vector KV effects, binary VFS moves, blocked-copy atomic denial, byte mutation/hash rejection and native checkpoint/reopen are verified. The fixture composition is not a mandated wire/grant protocol or an engine that verifies arbitrary provider assertions.

## Required callbacks

Provide all callbacks when constructing the receiving fort. A missing provider denies.

1. `verifySignature({bytes, operationRef, proof})` verifies the actual canonical bytes against a trusted key/identity mapping. Return portable `{id, ...}` only after verification, otherwise null/throw. The proof scheme, strict encoding/length checks, key custody and key revocation belong to that owner. No serialized `actor`, role claim or `trusted` flag substitutes for verification.
2. `resolvePolicy({operation, identity, operationRef})` independently verifies historical policy, membership, grant/expiry/revocation and amendment ordering. Return `{status: 'ordered', group, frontier, policy, actor}` only for that exact authenticated identity and position. `policy` must be a compiled Starfort instance with the exact signed policyRef/version; `actor.id` must equal verified identity.id. The selected compiled-policy reference is pinned and principal state is copied before another asynchronous provider runs; mutable provider history cannot swap in a newer grant or denial during source verification. Unresolved/conflicting/missing authority denies; the recipient's current policy is never borrowed.
3. `resolveEffects({operation, identity, operationRef})` verifies the database source proof and derives **all actual effects**, not the mutation's smaller asserted diff. Return `{sourceRef, group, frontier, policyRef, policyVersion, effects}`. Every binding and canonical effects must exactly match the signed operation. The copied effects then pass the optional trusted host decoder, with cardinality preserved, and go through the historical policy's ordinary all-effects matcher, including actual changed-field derivation.

The provider seams are explicit trust boundaries, not built-in verification of a grant chain. A host must authenticate its retained history and group ordering before returning `ordered`. Supplied callbacks that simply echo incoming claims do not meet this contract. Source data, identities and role arrays are not returned in decisions. A denied result contains a reason code; successful/historical matching decisions include policy identity and operationRef. Provider failure denies without exposing raw errors.

## Ordering and limits

Revocation and expiration must have an explicit effective position. A historically valid operation may remain valid at its old position after current membership changes; applying it again is a separate host admission/deduplication decision. Concurrent conflicting amendments remain denied/unverifiable until the governing owner supplies explicit ordered evidence. Starfort does not invent receive-order consensus, CRDT settlement or ledger finality.

The deterministic fake peers exercise real Ed25519 operation signatures and independently signed group-policy/grant certificates using two **public RFC8032 fixture seeds**. The host-fixture certificate domain is test-only, not a production amendment protocol. Tests cover two-peer agreement, mutated bytes/signatures, forged grants/amendments, ordered revocation and causal expiry, explicit conflict resolution, missing history, policy drift, source/group/frontier mismatch and incomplete effects.

DBed retains causal records, receipts, migration/history selection, final synchronous transaction fences and actual durable admission. Its `access.verify` now optionally receives derived detached `{recordRef,effects,origin,receiver,duplicate}` evidence for exact record admission. The hook alone does not prove all remote records are signed or historically authorized. Hosts must authenticate retained group/source history, handle separate artifact proofs and fence coherent effective ordering; no incoming actor/role assertion grants authority. Durable grant-chain storage and production governance are not supplied by Starfort. At-rest secrecy remains Levelplane-owned; signing does not encrypt the payload.
