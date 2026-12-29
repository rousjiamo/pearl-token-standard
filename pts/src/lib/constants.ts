export enum Postage {
    METADATA_POSTAGE = 546,
    GUARD_POSTAGE = 546,
    MINTER_POSTAGE = 546,
    TOKEN_POSTAGE = 546,
    NFT_POSTAGE = 546,
}

const INT32_MAX = 2147483647n;

export const MAX_TOTAL_SUPPLY = INT32_MAX;

export type SupportedNetwork =
  | 'btc-signet'
  | 'fractal-mainnet'
  | 'fractal-testnet'
  | 'pearl-mainnet'
  | 'pearl-testnet'
  | 'pearl-regtest';

// Pearl network params mirror pearl-contract @b14430e (source of truth there; inlined here for self-containment).
// pubKeyHash/scriptHash are placeholders: the Pearl consensus layer has no such output types.
export const pearlMainnet = {
  messagePrefix: 'Pearl Signed Message:\n',
  bech32: 'prl',
  bip32: { public: 0x04b24746, private: 0x04b2430c }, // zpub/zprv (mainnet)
  pubKeyHash: 0x00, // placeholder: Pearl has no P2PKH outputs (disabled type)
  scriptHash: 0x05, // placeholder: Pearl has no P2SH outputs (disabled type)
  wif: 0x80,
};
export const pearlTestnet = {
  messagePrefix: 'Pearl Signed Message:\n',
  bech32: 'tprl',
  bip32: { public: 0x045f1cf6, private: 0x045f18bc }, // non-mainnet zpub/zprv (v1.5.7 params.go:535/:539-540)
  pubKeyHash: 0x00,
  scriptHash: 0x05,
  wif: 0xef,
};
export const pearlRegtest = {
  messagePrefix: 'Pearl Signed Message:\n',
  bech32: 'rprl',
  bip32: { public: 0x045f1cf6, private: 0x045f18bc }, // same as testnet (params.go:631/:635-636)
  pubKeyHash: 0x00,
  scriptHash: 0x05,
  wif: 0xef,
};
