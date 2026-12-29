import { expect } from 'chai';
import { createRequire } from 'module';
import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { Tap } from '@cmdcode/tapscript';
import { bn } from '@scrypt-inc/bitcoinjs-lib';
import { TAPROOT_ONLY_SCRIPT_SPENT_KEY } from '@scrypt-inc/scrypt-ts-btc';
import { CAT20Guard1TokenType, CAT20Guard2TokenTypes,
    CAT20_GUARD_ALIASES,
    CAT20GuardCovenant,
    CAT20GuardConstState,
    CAT20GuardStateLib,
    CAT20StateLib,
} from '@pearl/cat-sdk';
import { loadAllArtifacts } from './features/cat20/utils';

const manifest = JSON.parse(readFileSync('guard-capacity-manifest.json', 'utf8'));
const sha256 = (value: Buffer) => createHash('sha256').update(value).digest('hex');
const hash160 = (hex: string) =>
    createHash('ripemd160').update(createHash('sha256').update(Buffer.from(hex, 'hex')).digest()).digest('hex');
const pack = (value: bigint) => Buffer.from(bn.bn2Buf(value)).toString('hex');

describe('CAT20Guard capacity tree manifest and golden vectors', () => {
    before(() => {
        loadAllArtifacts();
    });

    it('pins the exact alias order, artifact hashes, root, and control blocks', () => {
        // commit provenance is deliberately NOT pinned here: a single commit
        // cannot self-reference, so the manifest's generatedFromCommit names
        // the parent of the commit carrying it. Content is what is pinned.
        expect(manifest.stateLayout).to.equal('ft-guard-state-2');
        expect(manifest.burnLocation).to.equal('CAT20GuardConstState.tokenBurnAmounts');
        expect(manifest.aliases).to.deep.equal(CAT20_GUARD_ALIASES);
        expect(manifest.leaves.map((leaf) => leaf.alias)).to.deep.equal(CAT20_GUARD_ALIASES);
        expect(manifest.treeAlgorithm.api).to.equal('@cmdcode/tapscript Tap.tree.getRoot');
        expect(manifest.treeAlgorithm.rule).to.equal(
            'recursive lexicographic leaf sort, duplicate the odd last leaf, then hash sorted pairs as TapBranch recursively',
        );
        const readTapscriptPackage = (resolver) => {
            const entry = resolver.resolve('@cmdcode/tapscript');
            return JSON.parse(readFileSync(new URL('../package.json', `file://${entry}`), 'utf8'));
        };
        const directPackage = readTapscriptPackage(createRequire(import.meta.url));
        const frameworkPackage = readTapscriptPackage(
            createRequire(new URL('../../node_modules/@scrypt-inc/scrypt-ts-btc/dist/esm/covenant.js', import.meta.url)),
        );
        expect(manifest.treeAlgorithm.ptsDirectVersion).to.equal(directPackage.version).to.equal('1.4.4');
        expect(manifest.treeAlgorithm.covenantFrameworkVersion)
            .to.equal(frameworkPackage.version)
            .to.equal('1.4.6');

        const guard = new CAT20GuardCovenant();
        expect(Object.keys(guard.subContracts)).to.deep.equal(CAT20_GUARD_ALIASES);
        expect(guard.tpubkey).to.equal(manifest.outputKey);
        expect(guard.lockingScriptHex).to.equal(manifest.lockingScript);
        expect(Tap.tree.getRoot(CAT20_GUARD_ALIASES.map((alias) => guard.getSubContract(alias)!.tapScript)).hex).to.equal(
            manifest.merkleRoot,
        );

        const stateType = readFileSync('artifacts/cat20/cat20GuardState.json', 'utf8');
        const expectedStateType = JSON.parse(stateType).stateType;
        for (const leaf of manifest.leaves) {
            const artifactBytes = readFileSync(`artifacts/${leaf.artifact}`);
            const artifact = JSON.parse(artifactBytes.toString('utf8'));
            const contract = guard.getSubContract(leaf.alias)!;
            expect(artifact.contract).to.equal(leaf.contract);
            expect(artifact.md5).to.equal(leaf.md5);
            expect(artifact.stateType).to.equal(expectedStateType);
            expect(sha256(Buffer.from(artifact.hex, 'utf8'))).to.equal(leaf.hexSha256);
            expect(artifact.hex.length / 2).to.equal(leaf.artifactHexBytes);
            expect(contract.lockingScript.toHex()).to.equal(leaf.leafScriptHex);
            expect(contract.lockingScript.toHex().length / 2).to.equal(leaf.leafScriptBytes);
            expect(contract.controlBlock).to.equal(leaf.controlBlock);
            expect(contract.controlBlock.length / 2).to.equal(leaf.controlBlockBytes);
            expect(contract.controlBlock.slice(2, 66)).to.equal(TAPROOT_ONLY_SCRIPT_SPENT_KEY);
        }
        expect(() => guard.verifyWitnessProgram([new Uint8Array(64)])).to.throw('not allowed key path spending');
    });

    it('pins distinct pack bytes, field hashes, and full state hashes on every leaf', () => {
        const hashes = new Set<string>();
        for (const golden of manifest.collisionGoldens) {
            const state = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
            state.tokenScripts[0] = `5120${'11'.repeat(32)}`;
            state.tokenScripts[1] = `5120${'22'.repeat(32)}`;
            golden.amounts.forEach((amount: string, index: number) => {
                state.tokenAmounts[index] = BigInt(amount);
            });
            expect(state.tokenAmounts.map((value) => pack(value))).to.deep.equal(golden.pack);
            expect(golden.pack.map(hash160)).to.deep.equal(golden.amountFieldHashes);
            const expectedHash = CAT20GuardStateLib.stateHash(state);
            expect(expectedHash).to.equal(golden.stateHash);
            hashes.add(expectedHash);
            expect(CAT20Guard1TokenType.stateHash(state)).to.equal(golden.stateHash);
            expect(CAT20Guard2TokenTypes.stateHash(state)).to.equal(golden.stateHash);
            expect(() => new CAT20GuardCovenant(state, undefined, 'guard1TokenType')).to.throw('cannot hold 2 token types');
            expect(new CAT20GuardCovenant(state, undefined, 'guard2TokenTypes').stateHash).to.equal(golden.stateHash);
        }
        expect(hashes.size).to.equal(manifest.collisionGoldens.length);
    });

    it('pins diagnostic goldens while production accepts only the VM domain', () => {
        const diagnosticFtStateHash = (amount: bigint) => hash160(hash160('11') + hash160(pack(amount)));
        const diagnosticGuardStateHash = (state: CAT20GuardConstState) => {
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
        const stateArtifact = JSON.parse(readFileSync('artifacts/cat20/cat20GuardState.json', 'utf8'));
        const guardStruct = stateArtifact.structs.find((struct) => struct.name.endsWith('CAT20GuardConstState'));
        expect(guardStruct.params.map((param) => `${param.name}:${param.type}`)).to.deep.equal([
            'inputStateHashes:bytes[6]',
            'tokenScripts:bytes[2]',
            'tokenAmounts:int[2]',
            'tokenBurnAmounts:int[2]',
            'tokenScriptIndexes:int[6]',
            'deployerAddr:bytes',
        ]);

        for (const golden of manifest.precisionGoldens) {
            const amount = BigInt(golden.amount);
            expect(pack(amount)).to.equal(golden.pack);
            expect(diagnosticFtStateHash(amount)).to.equal(golden.ftStateHash);
            const state = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
            state.tokenAmounts[0] = amount;
            expect(diagnosticGuardStateHash(state)).to.equal(golden.guardStateHash);
            const inVMInt32Domain = amount >= -2147483647n && amount <= 2147483647n;
            expect(golden.inVMInt32Domain).to.equal(inVMInt32Domain);
            if (golden.inVMInt32Domain) {
                expect(CAT20StateLib.stateHash({ ownerAddr: '11', amount })).to.equal(golden.ftStateHash);
                expect(CAT20GuardStateLib.stateHash(state)).to.equal(golden.guardStateHash);
                expect(CAT20Guard1TokenType.stateHash(state)).to.equal(golden.guardStateHash);
                expect(CAT20Guard2TokenTypes.stateHash(state)).to.equal(golden.guardStateHash);
            } else {
                expect(() => CAT20StateLib.stateHash({ ownerAddr: '11', amount })).to.throw('int32 out of range');
                expect(() => CAT20GuardStateLib.stateHash(state)).to.throw('int32 out of range');
                expect(() => CAT20Guard1TokenType.stateHash(state)).to.throw('int32 out of range');
                expect(() => CAT20Guard2TokenTypes.stateHash(state)).to.throw('int32 out of range');
            }
        }
    });
});
