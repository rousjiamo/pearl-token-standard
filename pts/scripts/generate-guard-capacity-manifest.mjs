import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Tap } from '@cmdcode/tapscript';
import { bn } from '@scrypt-inc/bitcoinjs-lib';
import {
  CAT20GuardCovenant,
  CAT20GuardStateLib,
  CAT20StateLib,
} from '../dist/esm/index.js';

const packageRoot = fileURLToPath(new URL('../', import.meta.url));
const readTapscriptPackage = (resolver) => {
  const entry = resolver.resolve('@cmdcode/tapscript');
  return JSON.parse(readFileSync(join(dirname(entry), '../package.json'), 'utf8'));
};
const directTapscriptPackage = readTapscriptPackage(createRequire(import.meta.url));
const frameworkTapscriptPackage = readTapscriptPackage(
  createRequire(new URL('../../node_modules/@scrypt-inc/scrypt-ts-btc/dist/esm/covenant.js', import.meta.url)),
);
const aliases = ['guard1TokenType', 'guard2TokenTypes'];
const artifactPaths = [
  'cat20/cat20Guard1TokenType.json',
  'cat20/cat20Guard2TokenTypes.json',
];
const sha256 = (value) => createHash('sha256').update(value).digest('hex');
const hash160 = (hex) =>
  createHash('ripemd160').update(createHash('sha256').update(Buffer.from(hex, 'hex')).digest()).digest('hex');
const pack = (value) => Buffer.from(bn.bn2Buf(value)).toString('hex');

const covenant = new CAT20GuardCovenant();
const leaves = aliases.map((alias, index) => {
  const relativePath = artifactPaths[index];
  const artifactBytes = readFileSync(`${packageRoot}artifacts/${relativePath}`);
  const artifact = JSON.parse(artifactBytes.toString('utf8'));
  const contract = covenant.getSubContract(alias);
  return {
    alias,
    artifact: relativePath,
    contract: artifact.contract,
    compilerVersion: artifact.compilerVersion,
    md5: artifact.md5,
    hexSha256: sha256(Buffer.from(artifact.hex, 'utf8')),
    artifactHexBytes: artifact.hex.length / 2,
    leafScriptHex: contract.lockingScript.toHex(),
    leafScriptBytes: contract.lockingScript.toHex().length / 2,
    controlBlock: contract.controlBlock,
    controlBlockBytes: contract.controlBlock.length / 2,
  };
});

const collisionPairs = [
  [1n, 0n],
  [0n, 1n],
  [256n, 0n],
  [0n, 256n],
  [1n, 513n],
  [257n, 2n],
];
const collisionGoldens = collisionPairs.map((pair) => {
  const state = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
  state.tokenScripts[0] = `5120${'11'.repeat(32)}`;
  state.tokenScripts[1] = `5120${'22'.repeat(32)}`;
  state.tokenAmounts[0] = pair[0];
  state.tokenAmounts[1] = pair[1];
  const amounts = [...state.tokenAmounts];
  const packs = amounts.map(pack);
  return {
    amounts: amounts.map(String),
    pack: packs,
    amountFieldHashes: packs.map(hash160),
    stateHash: CAT20GuardStateLib.stateHash(state),
  };
});

const precisionAmounts = [
  -(1n << 31n),
  -((1n << 31n) - 1n),
  (1n << 31n) - 1n,
  1n << 31n,
  (1n << 32n) - 1n,
  1n << 32n,
  (1n << 32n) + 1n,
  (1n << 33n) + 1n,
  1n << 53n,
  (1n << 53n) + 1n,
];
const diagnosticFtStateHash = (amount) => hash160(hash160('11') + hash160(pack(amount)));
const diagnosticGuardStateHash = (state) => {
  const fieldHashes = [
    ...state.inputStateHashes.map(hash160),
    ...state.tokenScripts.map(hash160),
    ...state.tokenAmounts.map((value) => hash160(pack(value))),
    ...state.tokenBurnAmounts.map((value) => hash160(pack(value))),
    ...state.tokenScriptIndexes.map((value) => hash160(pack(value))),
    hash160(state.deployerAddr),
  ];
  return hash160(fieldHashes.join(''));
};
const precisionGoldens = precisionAmounts.map((amount) => {
  const state = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
  state.tokenAmounts[0] = amount;
  const inVMInt32Domain = amount >= -2147483647n && amount <= 2147483647n;
  if (inVMInt32Domain) {
    if (CAT20StateLib.stateHash({ ownerAddr: '11', amount }) !== diagnosticFtStateHash(amount)) {
      throw new Error(`CAT20State diagnostic hash mismatch at ${amount}`);
    }
    if (CAT20GuardStateLib.stateHash(state) !== diagnosticGuardStateHash(state)) {
      throw new Error(`Guard diagnostic hash mismatch at ${amount}`);
    }
  }
  return {
    amount: String(amount),
    pack: pack(amount),
    inVMInt32Domain,
    ftStateHash: diagnosticFtStateHash(amount),
    guardStateHash: diagnosticGuardStateHash(state),
  };
});

const manifest = {
  version: 'ft-guard-capacity-spike-v1',
  stateLayout: 'ft-guard-state-2',
  burnLocation: 'CAT20GuardConstState.tokenBurnAmounts',
  keyPathSpending: false,
  // HEAD at generation time = the parent of the commit carrying this file (a commit cannot self-reference);
  // the pinned artifact hashes/roots in this file are authoritative, not this field.
  generatedFromCommit: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
  sourceState: 'P1 deployerAddr worktree',
  toolchain: {
    node: process.version,
    compilerVersion: leaves[0].compilerVersion,
  },
  aliases,
  treeAlgorithm: {
    api: '@cmdcode/tapscript Tap.tree.getRoot',
    ptsDirectVersion: directTapscriptPackage.version,
    covenantFrameworkVersion: frameworkTapscriptPackage.version,
    rule: 'recursive lexicographic leaf sort, duplicate the odd last leaf, then hash sorted pairs as TapBranch recursively',
  },
  merkleRoot: Tap.tree.getRoot(aliases.map((alias) => covenant.getSubContract(alias).tapScript)).hex,
  outputKey: covenant.tpubkey,
  lockingScript: covenant.lockingScriptHex,
  leaves,
  collisionGoldens,
  precisionGoldens,
};

writeFileSync(`${packageRoot}guard-capacity-manifest.json`, `${JSON.stringify(manifest, null, 2)}\n`);
console.log(`wrote guard-capacity-manifest.json: ${aliases.join(', ')}`);
