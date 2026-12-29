# Pearl Token Standard

Contracts and TypeScript SDK for the Pearl Token Standard (`cat20` and `cat721`
token standards on Pearl), packaged as `@pearl/cat-sdk` (version `2.0.3`).

This repository is a focused snapshot of the Pearl Token Standard SDK. It uses an
npm workspace containing a single package at `pts/`.

## Upstream and Credit

This project references and is built on top of
[CATProtocol/cat-token-box](https://github.com/CATProtocol/cat-token-box)
(`@cat-protocol/cat-sdk-v2`, MIT). **All original protocol, contract, and SDK
work belongs to CAT Protocol and the original authors and contributors of
`cat-token-box`.** Pearl Token Standard only makes a set of optimizations and
adaptations on top of their original work (such as the guard split,
`destroyMinter` closed-minter option, `singleSend` leading outputs, Pearl
network constants, and 32-byte sha256 owner identity — see the full list in
[pts/README.md](./pts/README.md)).

## Ecosystem

- **PearlSwap** (AMM DEX on Pearl Chain — swap, liquidity pools, and cross-chain bridge):
  - Website: [pearlswap.fun](https://pearlswap.fun)
  - Bridge: [pearlswap.fun/?tab=bridge](https://pearlswap.fun/?tab=bridge)
- **Pearl Wallet** (browser extension wallet for Pearl Chain):
  - Download & installation page: [pearlswap.fun/wallet](https://pearlswap.fun/wallet)
  - Chrome Web Store: [Pearl Wallet on Chrome Web Store](https://chromewebstore.google.com/detail/jcpngpdlgkcfbacdojdnjlijchmfgeip)

## Layout

- `pts/package.json` — package manifest for `@pearl/cat-sdk`
- `pts/src/contracts/` — sCrypt smart contracts and libraries
- `pts/src/covenants/` — covenant wrappers used by transactions
- `pts/src/features/` — high-level `cat20` / `cat721` operations
  (deploy, mint, send, split, merge, burn, airdrop)
- `pts/src/lib/` — shared constants, metadata, provider types, and utilities
- `pts/tests/` — unit and script-VM verification tests
- `pts/scripts/` — compiler toolchain verification and package build scripts
- `patches/` — `patch-package` patches applied to `scrypt-ts-btc` at `postinstall`
- `scripts/` — build stub bootstrap and compiled bytecode (`hex`) baseline gate

## Prerequisites

- Node.js `20.20.2` (see `.nvmrc`) and npm `10.8.2`
- The compiler toolchain is integrity-pinned and verified by
  `pts/scripts/toolchain.mjs` (`@scrypt-inc/cli-btc` `1.0.4` in an
  isolated `.pearlswap-cli/` directory and `scryptc` `1.20.0+commit.693498a`
  verified by sha256). Do not modify the pin files to bypass verification.

## Install, build, test

Run all commands from the repository root:

```sh
npm ci                  # installs workspace deps and runs patch-package (postinstall)
npm run compile:sdk     # compiles contracts to pts/artifacts
npm run build:sdk       # builds CJS + ESM dist output and runs package smoke check
npm run gate            # compile:sdk + build:sdk + hex-baseline gate
npm test -w pts         # typecheck + mocha unit/VM test suite (also runs pretest build)
```

`npm run test:sdk` is equivalent to `npm test -w pts`.

`npm run gate:hex` (the final step of `npm run gate`) checks the compiled contract
`lockingScript` hex sha256 values against `scripts/hex-baseline.json` and fails on
any mismatch or missing artifact.

## Using the SDK

The package name is `@pearl/cat-sdk`. Until it is published to the public npm
registry, use it directly from a source build of this repository:

1. In this repository root, install dependencies and build the package:

   ```sh
   npm ci
   npm run build:sdk
   ```

   This produces the `pts/dist/` outputs (`pts/dist/cjs`, `pts/dist/esm`,
   `pts/dist/types`) and the compiled `pts/artifacts/` that the package links.

2. Reference it from your own project's `package.json` by local path (adjust the
   relative path to match your checkout), then install dependencies:

   ```json
   {
     "dependencies": {
       "@pearl/cat-sdk": "file:../pearl-token-standard/pts"
     }
   }
   ```

   Alternatively, pack a tarball from this repository root and install that
   `.tgz` file (the package's `prepack` step maintains `scrypt.index.json`, and
   `dist/` is produced by `build:sdk`):

   ```sh
   npm pack -w pts
   # in your own project:
   npm install /path/to/pearl-cat-sdk-2.0.3.tgz
   ```

   Only after `@pearl/cat-sdk` is published to public npm in the future would
   `npm install @pearl/cat-sdk` from a registry apply.

```ts
import { CAT20, CAT721 } from '@pearl/cat-sdk';
```

Both CommonJS (`require('@pearl/cat-sdk')`) and ES module
(`import ... from '@pearl/cat-sdk'`) entry points are exported.

## License

MIT — see [LICENSE](./LICENSE) and [pts/LICENSE](./pts/LICENSE).
All original work is from [CATProtocol/cat-token-box](https://github.com/CATProtocol/cat-token-box)
(`@cat-protocol/cat-sdk-v2`, `Copyright (c) 2024 CAT Protocol Developers`);
the upstream copyright notice and MIT terms are retained as required.
