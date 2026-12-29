# @pearl/cat-sdk

TypeScript SDK for the Pearl Token Standard: issue, transfer, and burn
cat20 / cat721 on Pearl, with covenant wrappers and low-level contracts.

**Forked from [CAT Protocol](https://github.com/CATProtocol/cat-token-box)'s
`@cat-protocol/cat-sdk-v2`** (MIT). Names, file layout, and symbol names track
the upstream `cat20` / `cat721` spelling; see LICENSE for the upstream
copyright notice, which is retained as required.

## Differences kept from upstream (each deliberate)

- **Guard split**: `cat20Guard1TokenType` (single token type, pass-through)
  and `cat20Guard2TokenTypes` (two token types or burn) as separate leaves
  under one output key — the burn guard's executor-as-deployer design.
- **`destroyMinter`**: a closed-minter option that destroys the minter on the
  last mint (minterSatoshis = 0, no next-minter output).
- **`singleSend` leading outputs**: optional leading covenant outputs before
  the token outputs (op creation at output 1, escrow at output 2).
- **Pearl networks**: pearl-mainnet / pearl-testnet / pearl-regtest network
  constants and P2TR-only address families.
- **32-byte sha256 owner identity** (upstream used 20-byte hash160).
- Misc: unused-constant cleanup, typecheck gate over tests.

Regenerate test fixtures with `tests/gen-guard2-fixtures.ts`; gates:
`npm test` (mocha + typecheck), `npm run gate:hex` at the repo root.
