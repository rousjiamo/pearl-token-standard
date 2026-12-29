import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import {
    ExtPsbt,
    PubKey,
    Ripemd160,
    Sig,
    Witness,
    getBackTraceInfo,
    hash160,
} from '@scrypt-inc/scrypt-ts-btc';
import { Psbt, psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import {
    addrToP2trLockingScript,
    CAT20ClosedMinter,
    CAT20ClosedMinterCovenant,
    CAT20ClosedMinterUtxo,
    CAT20Covenant,
    CAT20OpenMinter,
    CAT20OpenMinterCovenant,
    CAT20OpenMinterUtxo,
    CAT721ClosedMinter,
    CAT721Covenant,
    CAT721MerkleLeaf,
    CAT721OpenMinter,
    CAT721OpenMinterCovenant,
    CAT721OpenMinterMerkleTree,
    CAT721OpenMinterMerkleTreeData,
    CAT721OpenMinterState,
    CAT721OpenMinterUtxo,
    ClosedMinterCat20Meta,
    ClosedMinterCat721Meta,
    HEIGHT,
    MerkleProof,
    OpenMinterCat20Meta,
    OpenMinterCat721Meta,
    Postage,
    ProofNodePos,
    catToXOnly,
    deployNft,
    getCatNFTCommitScript,
    isP2TR,
    pubKeyPrefix,
    satoshiToHex,
    scriptToP2tr,
    toTokenAddress,
    toXOnly,
} from '../src';
import { createNft as createCommitNft } from '../src/features/cat721/mint/cat721.js';
import { NFTClosedMinterCovenant, NFTClosedMinterUtxo } from './utils/testNFT/nftClosedMinterCovenant';
import { TestNFTGenerater } from './utils/testNFTGenerater';
import { deployClosedMinterToken, deployToken, loadAllArtifacts } from './features/cat20/utils';
import { loadAllArtifacts as loadAllNftArtifacts } from './features/cat721/utils';
import { testSigner } from './utils/testSigner';
import { testChainProvider, testUtxoProvider } from './utils/testProvider';
import { expectAllInputsVerify } from './utils/verify-helpers';
import { bvmVerify } from '@scrypt-inc/scrypt-ts-btc';

const { witnessStackToScriptWitness } = psbtutils;

/**
 * Minters only create outputs that carry a non-zero value, and a CAT20
 * minter is spent at input 0 (the CAT721 minters already require it).
 *
 * Every case is checked on the script VM with the witness the contract method
 * produces for exactly that transaction; the controls build the same
 * transaction with the regular 546-sat outputs at input 0 and verify.
 */

type MintCase = {
    /** spend a fee UTXO first so the minter sits at input 1 */
    minterAtInput1?: boolean;
    minterSatoshis?: number;
    tokenSatoshis?: number;
};

const MINTER = Postage.MINTER_POSTAGE as number;
const TOKEN = Postage.TOKEN_POSTAGE as number;

function expectRejected(psbt: ExtPsbt, index: number): void {
    const result = bvmVerify(psbt, index);
    expect(result, `input ${index} must be rejected by the script VM`).to.not.equal(true);
}

/** finalize every non-minter input with its own key, the minter with the captured witness */
function finalizeMint(psbt: ExtPsbt, minterIndex: number, witness: Witness): void {
    for (let i = 0; i < psbt.txInputs.length; i += 1) {
        if (i !== minterIndex) psbt.finalizeInput(i);
    }
    psbt.finalizeInput(minterIndex, () => ({ finalScriptWitness: witnessStackToScriptWitness(witness) }));
}

describe('minter outputs carry a non-zero value and the CAT20 minter is input 0', () => {
    let address: string;
    let pubkey: string;
    let receiver: Ripemd160;

    before(async function () {
        this.timeout(180_000);
        loadAllArtifacts();
        loadAllNftArtifacts();
        address = await testSigner.getAddress();
        pubkey = await testSigner.getPublicKey();
        receiver = Ripemd160(toTokenAddress(address));
    });

    // ------------------------------------------------------ CAT20 closed minter
    describe('CAT20 closed minter', () => {
        let metadata: ClosedMinterCat20Meta;
        let tokenId: string;
        let tokenAddr: string;
        let minterAddr: string;
        let genesisTxHex: string;
        let revealTxHex: string;
        let minterUtxo: CAT20ClosedMinterUtxo;

        before(async function () {
            this.timeout(180_000);
            metadata = { name: 'm402', symbol: 'M402', decimals: 0, minterMd5: '' };
            const deploy = await deployClosedMinterToken(metadata);
            tokenId = deploy.tokenId;
            tokenAddr = deploy.tokenAddr;
            minterAddr = deploy.minterAddr;
            genesisTxHex = deploy.genesisTx.extractTransaction().toHex();
            revealTxHex = deploy.revealTx.extractTransaction().toHex();
            minterUtxo = {
                txId: deploy.revealTx.extractTransaction().getId(),
                outputIndex: 1,
                script: addrToP2trLockingScript(minterAddr),
                satoshis: Postage.MINTER_POSTAGE,
                txHashPreimage: deploy.revealTx.txHashPreimage(),
                txoStateHashes: deploy.revealTx.getTxoStateHashes(),
                state: { tokenScript: addrToP2trLockingScript(tokenAddr) },
            };
        });

        async function build(c: MintCase): Promise<{ psbt: ExtPsbt; minterIndex: number }> {
            const minter = new CAT20ClosedMinterCovenant(tokenId, address, metadata, minterUtxo.state).bindToUtxo(minterUtxo);
            const nextMinter = new CAT20ClosedMinterCovenant(tokenId, address, metadata, minterUtxo.state);
            const token = new CAT20Covenant(minterAddr, { ownerAddr: receiver, amount: 100n });
            const minterSats = c.minterSatoshis ?? MINTER;
            const tokenSats = c.tokenSatoshis ?? TOKEN;
            const utxos = (await testUtxoProvider.getUtxos(address)).slice(0, 3);
            const psbt = new ExtPsbt();
            if (minterSats !== 0) psbt.addCovenantOutput(nextMinter, minterSats);
            psbt.addCovenantOutput(token, tokenSats);
            const minterIndex = c.minterAtInput1 ? 1 : 0;
            if (c.minterAtInput1) psbt.spendUTXO(utxos.slice(0, 1));
            psbt.addCovenantInput(minter);
            psbt.spendUTXO(c.minterAtInput1 ? utxos.slice(1) : utxos).change(address, 1);

            let contractRef: CAT20ClosedMinter;
            let witness: Witness;
            const invoke = (contract: CAT20ClosedMinter, cur: ExtPsbt): void => {
                contract.mint(
                    token.state,
                    isP2TR(address) ? '' : pubKeyPrefix(pubkey),
                    catToXOnly(pubkey, isP2TR(address)) as PubKey,
                    cur.getSig(minterIndex, { publicKey: pubkey }) as Sig,
                    satoshiToHex(BigInt(minterSats)),
                    satoshiToHex(BigInt(tokenSats)),
                    getBackTraceInfo(revealTxHex, genesisTxHex, 0),
                );
                contractRef = contract;
                witness = contract.methodCallToWitness();
            };
            psbt.updateCovenantInput(minterIndex, minter, { invokeMethod: invoke });
            psbt.combine(Psbt.fromHex(await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions())));
            invoke(contractRef!, psbt);
            finalizeMint(psbt, minterIndex, witness!);
            return { psbt, minterIndex };
        }

        it('control: minter at input 0 with 546-sat outputs verifies', async function () {
            this.timeout(120_000);
            expectAllInputsVerify((await build({})).psbt);
        });

        it('control: the final mint without a next minter verifies', async function () {
            this.timeout(120_000);
            expectAllInputsVerify((await build({ minterSatoshis: 0 })).psbt);
        });

        it('rejects the minter at input 1', async function () {
            this.timeout(120_000);
            const { psbt, minterIndex } = await build({ minterAtInput1: true });
            expect(minterIndex).to.equal(1);
            expectRejected(psbt, 1);
        });

        it('rejects a token output carrying zero value', async function () {
            this.timeout(120_000);
            expectRejected((await build({ tokenSatoshis: 0 })).psbt, 0);
        });
    });

    // -------------------------------------------------------- CAT20 open minter
    describe('CAT20 open minter', () => {
        let metadata: OpenMinterCat20Meta;
        let tokenId: string;
        let tokenAddr: string;
        let minterAddr: string;
        let genesisTxHex: string;
        let revealTxHex: string;
        let minterUtxo: CAT20OpenMinterUtxo;

        before(async function () {
            this.timeout(180_000);
            metadata = {
                name: 'o402',
                symbol: 'O402',
                decimals: 2,
                max: 21000000n,
                limit: 1000n,
                premine: 3150000n,
                preminerAddr: receiver,
                minterMd5: '',
            };
            const deploy = await deployToken(metadata);
            tokenId = deploy.tokenId;
            tokenAddr = deploy.tokenAddr;
            minterAddr = deploy.minterAddr;
            genesisTxHex = deploy.genesisTx.extractTransaction().toHex();
            revealTxHex = deploy.revealTx.extractTransaction().toHex();
            minterUtxo = {
                txId: deploy.revealTx.extractTransaction().getId(),
                outputIndex: 1,
                script: addrToP2trLockingScript(minterAddr),
                satoshis: Postage.MINTER_POSTAGE,
                txHashPreimage: deploy.revealTx.txHashPreimage(),
                txoStateHashes: deploy.revealTx.getTxoStateHashes(),
                state: {
                    tokenScript: addrToP2trLockingScript(tokenAddr),
                    hasMintedBefore: false,
                    remainingCount: (metadata.max - metadata.premine) / metadata.limit,
                },
            };
        });

        async function build(c: MintCase): Promise<{ psbt: ExtPsbt; minterIndex: number }> {
            const minter = new CAT20OpenMinterCovenant(tokenId, metadata, minterUtxo.state).bindToUtxo(minterUtxo);
            const internals = minter as unknown as {
                createNextMinters(): { nextMinters: CAT20OpenMinterCovenant[]; splitAmountList: [bigint, bigint] };
                createToken(to: Ripemd160): CAT20Covenant;
            };
            const { nextMinters, splitAmountList } = internals.createNextMinters();
            expect(nextMinters.length).to.be.greaterThan(0);
            const token = internals.createToken(receiver);
            const minterSats = c.minterSatoshis ?? MINTER;
            const tokenSats = c.tokenSatoshis ?? TOKEN;
            const utxos = (await testUtxoProvider.getUtxos(address)).slice(0, 3);
            const psbt = new ExtPsbt();
            for (const next of nextMinters) psbt.addCovenantOutput(next, minterSats);
            psbt.addCovenantOutput(token, tokenSats);
            const minterIndex = c.minterAtInput1 ? 1 : 0;
            if (c.minterAtInput1) psbt.spendUTXO(utxos.slice(0, 1));
            psbt.addCovenantInput(minter);
            psbt.spendUTXO(c.minterAtInput1 ? utxos.slice(1) : utxos).change(address, 1);

            let contractRef: CAT20OpenMinter;
            let witness: Witness;
            const invoke = (contract: CAT20OpenMinter, cur: ExtPsbt): void => {
                contract.mint(
                    token.state,
                    splitAmountList,
                    isP2TR(address) ? '' : pubKeyPrefix(pubkey),
                    catToXOnly(pubkey, isP2TR(address)) as PubKey,
                    cur.getSig(minterIndex, { publicKey: pubkey }) as Sig,
                    satoshiToHex(BigInt(minterSats)),
                    satoshiToHex(BigInt(tokenSats)),
                    getBackTraceInfo(revealTxHex, genesisTxHex, 0),
                );
                contractRef = contract;
                witness = contract.methodCallToWitness();
            };
            psbt.updateCovenantInput(minterIndex, minter, { invokeMethod: invoke });
            psbt.combine(Psbt.fromHex(await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions())));
            invoke(contractRef!, psbt);
            finalizeMint(psbt, minterIndex, witness!);
            return { psbt, minterIndex };
        }

        it('control: minter at input 0 with 546-sat outputs verifies', async function () {
            this.timeout(120_000);
            expectAllInputsVerify((await build({})).psbt);
        });

        it('rejects the minter at input 1', async function () {
            this.timeout(120_000);
            const { psbt, minterIndex } = await build({ minterAtInput1: true });
            expect(minterIndex).to.equal(1);
            expectRejected(psbt, 1);
        });

        it('rejects a token output carrying zero value', async function () {
            this.timeout(120_000);
            expectRejected((await build({ tokenSatoshis: 0 })).psbt, 0);
        });

        it('rejects a next-minter output carrying zero value', async function () {
            this.timeout(120_000);
            expectRejected((await build({ minterSatoshis: 0 })).psbt, 0);
        });
    });

    // ----------------------------------------------------- CAT721 closed minter
    describe('CAT721 closed minter', () => {
        let metadata: ClosedMinterCat721Meta;
        let collectionId: string;
        let minterAddr: string;
        let genesisTxHex: string;
        let revealTxHex: string;
        let minterUtxo: NFTClosedMinterUtxo;

        before(async function () {
            this.timeout(180_000);
            metadata = { name: 'n402', symbol: 'N402', max: 10n, minterMd5: '', description: '' };
            const generator = await TestNFTGenerater.init(metadata);
            collectionId = generator.deployInfo.collectionId;
            minterAddr = generator.deployInfo.minterAddr;
            genesisTxHex = generator.deployInfo.genesisTx.extractTransaction().toHex();
            revealTxHex = generator.deployInfo.revealTx.extractTransaction().toHex();
            minterUtxo = generator.minterUtxo;
        });

        async function build(c: MintCase): Promise<ExtPsbt> {
            const minter = new NFTClosedMinterCovenant(address, collectionId, metadata.max, minterUtxo.state).bindToUtxo(minterUtxo);
            const nextState = { ...minterUtxo.state, nextLocalId: minterUtxo.state.nextLocalId + 1n };
            const nextMinter = new NFTClosedMinterCovenant(address, collectionId, metadata.max, nextState);
            const nft = new CAT721Covenant(minterAddr, { ownerAddr: receiver, localId: minterUtxo.state.nextLocalId });
            const minterSats = c.minterSatoshis ?? MINTER;
            const nftSats = c.tokenSatoshis ?? TOKEN;
            const psbt = new ExtPsbt()
                .addCovenantOutput(nextMinter, minterSats)
                .addCovenantOutput(nft, nftSats)
                .addCovenantInput(minter);
            psbt.spendUTXO((await testUtxoProvider.getUtxos(address)).slice(0, 3)).change(address, 1);

            let contractRef: CAT721ClosedMinter;
            let witness: Witness;
            const invoke = (contract: CAT721ClosedMinter, cur: ExtPsbt): void => {
                contract.mint(
                    nft.state,
                    isP2TR(address) ? '' : pubKeyPrefix(pubkey),
                    catToXOnly(pubkey, isP2TR(address)) as PubKey,
                    cur.getSig(0, { publicKey: pubkey }) as Sig,
                    satoshiToHex(BigInt(minterSats)),
                    satoshiToHex(BigInt(nftSats)),
                    getBackTraceInfo(revealTxHex, genesisTxHex, 0),
                );
                contractRef = contract;
                witness = contract.methodCallToWitness();
            };
            psbt.updateCovenantInput(0, minter, { invokeMethod: invoke });
            psbt.combine(Psbt.fromHex(await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions())));
            invoke(contractRef!, psbt);
            finalizeMint(psbt, 0, witness!);
            return psbt;
        }

        it('control: 546-sat outputs verify', async function () {
            this.timeout(120_000);
            expectAllInputsVerify(await build({}));
        });

        it('rejects an nft output carrying zero value', async function () {
            this.timeout(120_000);
            expectRejected(await build({ tokenSatoshis: 0 }), 0);
        });

        it('rejects a next-minter output carrying zero value', async function () {
            this.timeout(120_000);
            expectRejected(await build({ minterSatoshis: 0 }), 0);
        });
    });

    // ------------------------------------------------------- CAT721 open minter
    describe('CAT721 open minter', () => {
        let metadata: OpenMinterCat721Meta;
        let leaves: CAT721MerkleLeaf[];
        let collectionId: string;
        let minterUtxo: CAT721OpenMinterUtxo;
        let genesisTxHex: string;
        let revealTxHex: string;

        before(async function () {
            this.timeout(180_000);
            metadata = { name: 'p402', symbol: 'P402', max: 4n, premine: 0n, minterMd5: '', description: '' };
            leaves = Array.from({ length: 4 }, (_, localId) => {
                const commitScript = getCatNFTCommitScript(toXOnly(pubkey, isP2TR(address)), { localId: BigInt(localId) });
                return {
                    commitScript: scriptToP2tr(Buffer.from(commitScript, 'hex')).p2trLockingScript,
                    localId: BigInt(localId),
                    isMined: false,
                };
            });
            const tree = new CAT721OpenMinterMerkleTreeData(leaves.map((leaf) => ({ ...leaf })), HEIGHT);
            const deployed = await deployNft(testSigner, testUtxoProvider, testChainProvider, metadata, tree.merkleRoot, 1);
            minterUtxo = { ...deployed.minter.utxo!, state: deployed.minter.state! };
            collectionId = deployed.collectionId;
            genesisTxHex = deployed.genesisTx.extractTransaction().toHex();
            revealTxHex = deployed.revealTx.extractTransaction().toHex();
        });

        function nextRoot(state: CAT721OpenMinterState, commitScript: string, proof: MerkleProof, pos: ProofNodePos): string {
            let root = CAT721OpenMinterMerkleTree.leafStateHash({ commitScript, localId: state.nextLocalId, isMined: true });
            for (let i = 0; i < HEIGHT - 1; i += 1) {
                root = pos[i] ? hash160(root + proof[i]) : hash160(proof[i] + root);
            }
            return root;
        }

        async function build(c: MintCase): Promise<ExtPsbt> {
            const tree = new CAT721OpenMinterMerkleTreeData(leaves.map((leaf) => ({ ...leaf })), HEIGHT);
            const merkle = tree.getMerklePath(0);
            const proof = [...merkle.neighbor] as MerkleProof;
            const proofNodePos = [...merkle.neighborType] as ProofNodePos;
            const merkleRoot = nextRoot(minterUtxo.state, tree.getLeaf(0).commitScript, proof, proofNodePos);
            const minter = new CAT721OpenMinterCovenant(collectionId, metadata, minterUtxo.state).bindToUtxo(minterUtxo);
            const { commitPsbt, nftCommitScript, cblock } = await createCommitNft(
                testSigner,
                { contentType: '', contentBody: '', nftmetadata: { localId: 0n } },
                await testUtxoProvider.getUtxos(address),
                1,
            );
            const minterSats = c.minterSatoshis ?? MINTER;
            const nftSats = c.tokenSatoshis ?? TOKEN;
            // buildMintTx reads the output values from Postage: set them for this one build
            const postage = Postage as unknown as Record<string, number>;
            postage.MINTER_POSTAGE = minterSats;
            postage.TOKEN_POSTAGE = nftSats;
            let mintTx: ExtPsbt;
            try {
                ({ mintTx } = CAT721OpenMinterCovenant.buildMintTx(
                    genesisTxHex,
                    revealTxHex,
                    minter,
                    receiver,
                    nftCommitScript,
                    cblock,
                    commitPsbt.getUtxo(0),
                    proof,
                    proofNodePos,
                    merkleRoot,
                    [commitPsbt.getChangeUTXO()],
                    1,
                    address,
                    address,
                    pubkey,
                ));
            } finally {
                postage.MINTER_POSTAGE = MINTER;
                postage.TOKEN_POSTAGE = TOKEN;
            }
            expect(mintTx.txOutputs[1].value).to.equal(BigInt(minterSats));
            expect(mintTx.txOutputs[2].value).to.equal(BigInt(nftSats));
            mintTx.combine(Psbt.fromHex(await testSigner.signPsbt(mintTx.toHex(), mintTx.psbtOptions())));
            const contract = minter.getSubContract() as CAT721OpenMinter;
            const nft = new CAT721Covenant(minter.address, { ownerAddr: receiver, localId: minterUtxo.state.nextLocalId });
            contract.mint(
                nft.state,
                proof,
                proofNodePos,
                isP2TR(address) ? '' : pubKeyPrefix(pubkey),
                PubKey(toXOnly(pubkey, isP2TR(address))),
                mintTx.getSig(0, { publicKey: pubkey }),
                satoshiToHex(BigInt(minterSats)),
                satoshiToHex(BigInt(nftSats)),
                getBackTraceInfo(revealTxHex, genesisTxHex, 0),
            );
            finalizeMint(mintTx, 0, contract.methodCallToWitness());
            return mintTx;
        }

        it('control: 546-sat outputs verify', async function () {
            this.timeout(120_000);
            expectAllInputsVerify(await build({}));
        });

        it('rejects an nft output carrying zero value', async function () {
            this.timeout(120_000);
            expectRejected(await build({ tokenSatoshis: 0 }), 0);
        });

        it('rejects a next-minter output carrying zero value', async function () {
            this.timeout(120_000);
            expectRejected(await build({ minterSatoshis: 0 }), 0);
        });
    });
});
