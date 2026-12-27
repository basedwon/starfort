# Reproduce the browser distributions

The SDKs support Node 16+ at runtime. Use Node 22 and npm 10 for the pinned
Rollup build toolchain in this directory. Work in a fresh source checkout.
For Mosdif and Starfort there are no runtime dependency inputs.

DBed uses these **exact** build-time runtime inputs:
- Levelplane 0.2.0 (caller-supplied browser root; not bundled).
- Mosdif 0.1.0 (bundled).
- Starfort 0.1.0 (bundled).

The public package retains the ordinary SemVer ranges in its manifest.
The exact archive integrity and SHA-256 inputs are recorded in
`runtime-inputs.json` (DBed's source projection) and the release receipt.
After publication, download the three exact archives with
`npm pack levelplane@0.2.0 mosdif@0.1.0 starfort@0.1.0`, verify their
SHA-256 against that file, then install them as build inputs without
rewriting the root manifest:

```sh
npm install --no-save --package-lock=false --ignore-scripts \
  ./levelplane-0.2.0.tgz ./mosdif-0.1.0.tgz ./starfort-0.1.0.tgz
```

Before publication use the exact approved local archives instead. For
Mosdif and Starfort, skip that step. Build with the independent locked
toolchain:

```sh
npm --prefix build ci --ignore-scripts
npm --prefix build run build
npm pack --ignore-scripts
```

The generated ESM and IIFE carry the full MIT notice; DBed's notice names its
bundled MIT dependencies. The build toolchain and public regression tests
are source-repository content, excluded from the runtime tarball. The
release checksums identify the original approved archive and browser files;
never substitute locally rebuilt bytes for them. The checked versions and
notice-bearing configuration are shared with the Forge release builder.
