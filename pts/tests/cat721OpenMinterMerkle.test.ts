import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import { ExtPsbt, PubKey, Ripemd160, getBackTraceInfo, hash160, uint8ArrayToHex } from '@scrypt-inc/scrypt-ts-btc';
import { Psbt, psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import {
    CAT721,
    CAT721Covenant,
    CAT721MerkleLeaf,
    CAT721OpenMinter,
    CAT721OpenMinterCovenant,
    CAT721OpenMinterMerkleTree,
    CAT721OpenMinterMerkleTreeData,
    CAT721OpenMinterState,
    CAT721OpenMinterUtxo,
    HEIGHT,
    MerkleProof,
    OpenMinterCat721Meta,
    Postage,
    ProofNodePos,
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
import { loadAllArtifacts } from './features/cat721/utils';
import { testSigner } from './utils/testSigner';
import { testChainProvider, testUtxoProvider } from './utils/testProvider';
import { expectAllInputsVerify, expectInputRejectedByVm } from './utils/verify-helpers';

type InitialCase = 'control' | 'forged' | 'otherLeaf';

type MintResult = {
    mintTx: ExtPsbt;
    nextMinter: CAT721OpenMinterCovenant;
    nextMerkleRoot: string;
    controlMerkleRoot?: string;
    tree: CAT721OpenMinterMerkleTreeData;
};

describe('CAT721 open-minter Merkle proofs', () => {
    let address: string;
    let receiver: Ripemd160;
    let metadata: OpenMinterCat721Meta;
    let leaves: CAT721MerkleLeaf[];
    let collectionId: string;
    let initialMinter: CAT721OpenMinterCovenant;
    let initialMinterUtxo: CAT721OpenMinterUtxo;
    let genesisTxHex: string;
    let revealTxHex: string;

    before(async function () {
        this.timeout(180_000);
        loadAllArtifacts();
        address = await testSigner.getAddress();
        receiver = Ripemd160(toTokenAddress(address));
        const pubkey = await testSigner.getPublicKey();
        metadata = { name: 't9', symbol: 'T9', max: 4n, premine: 0n, minterMd5: '', description: '' };
        leaves = Array.from({ length: 4 }, (_, localId) => {
            const commitScript = getCatNFTCommitScript(toXOnly(pubkey, isP2TR(address)), { localId: BigInt(localId) });
            return {
                commitScript: scriptToP2tr(Buffer.from(commitScript, 'hex')).p2trLockingScript,
                localId: BigInt(localId),
                isMined: false,
            };
        });
        const tree = freshTree();
        const deployed = await deployNft(testSigner, testUtxoProvider, testChainProvider, metadata, tree.merkleRoot, 1);
        initialMinter = deployed.minter;
        initialMinterUtxo = { ...initialMinter.utxo!, state: initialMinter.state! };
        collectionId = deployed.collectionId;
        genesisTxHex = deployed.genesisTx.extractTransaction().toHex();
        revealTxHex = deployed.revealTx.extractTransaction().toHex();
    });

    function freshTree(): CAT721OpenMinterMerkleTreeData {
        return new CAT721OpenMinterMerkleTreeData(
            leaves.map((leaf) => ({ ...leaf })),
            HEIGHT,
        );
    }

    function rootAfterUpdate(
        state: CAT721OpenMinterState,
        commitScript: string,
        proof: MerkleProof,
        proofNodePos: ProofNodePos,
    ): string {
        let oldRoot = CAT721OpenMinterMerkleTree.leafStateHash({
            commitScript,
            localId: state.nextLocalId,
            isMined: false,
        });
        let newRoot = CAT721OpenMinterMerkleTree.leafStateHash({
            commitScript,
            localId: state.nextLocalId,
            isMined: true,
        });
        for (let i = 0; i < HEIGHT - 1; i += 1) {
            if (proofNodePos[i]) {
                oldRoot = hash160(oldRoot + proof[i]);
                newRoot = hash160(newRoot + proof[i]);
            } else {
                oldRoot = hash160(proof[i] + oldRoot);
                newRoot = hash160(proof[i] + newRoot);
            }
        }
        return newRoot;
    }

    async function mintWithProof(input: {
        minterUtxo: CAT721OpenMinterUtxo;
        spentMinterTxHex: string;
        spentMinterPreTxHex: string;
        commitLocalId: number;
        proof: MerkleProof;
        proofNodePos: ProofNodePos;
        nextMerkleRoot: string;
        tree: CAT721OpenMinterMerkleTreeData;
    }): Promise<MintResult> {
        const minter = new CAT721OpenMinterCovenant(collectionId, metadata, input.minterUtxo.state).bindToUtxo(
            input.minterUtxo,
        );
        const { commitPsbt, nftCommitScript, cblock } = await createCommitNft(
            testSigner,
            {
                contentType: '',
                contentBody: '',
                nftmetadata: { localId: BigInt(input.commitLocalId) },
            },
            await testUtxoProvider.getUtxos(address),
            1,
        );
        const pubkey = await testSigner.getPublicKey();
        const { mintTx, nextMinter } = CAT721OpenMinterCovenant.buildMintTx(
            input.spentMinterPreTxHex,
            input.spentMinterTxHex,
            minter,
            receiver,
            nftCommitScript,
            cblock,
            commitPsbt.getUtxo(0),
            input.proof,
            input.proofNodePos,
            input.nextMerkleRoot,
            [commitPsbt.getChangeUTXO()],
            1,
            address,
            address,
            pubkey,
        );
        const signed = await testSigner.signPsbt(mintTx.toHex(), mintTx.psbtOptions());
        mintTx.combine(Psbt.fromHex(signed));
        const contract = minter.getSubContract() as CAT721OpenMinter;
        const nft = new CAT721Covenant(minter.address, {
            ownerAddr: receiver,
            localId: input.minterUtxo.state.nextLocalId,
        });
        contract.mint(
            nft.state,
            input.proof,
            input.proofNodePos,
            isP2TR(address) ? '' : pubKeyPrefix(pubkey),
            PubKey(toXOnly(pubkey, isP2TR(address))),
            mintTx.getSig(0, { publicKey: pubkey }),
            satoshiToHex(BigInt(Postage.MINTER_POSTAGE)),
            satoshiToHex(BigInt(Postage.TOKEN_POSTAGE)),
            getBackTraceInfo(input.spentMinterTxHex, input.spentMinterPreTxHex, 0),
        );
        const witness = contract.methodCallToWitness();
        for (let i = 1; i < mintTx.txInputs.length; i += 1) mintTx.finalizeInput(i);
        mintTx.finalizeInput(0, () => ({ finalScriptWitness: psbtutils.witnessStackToScriptWitness(witness) }));
        return { mintTx, nextMinter, nextMerkleRoot: input.nextMerkleRoot, tree: input.tree };
    }

    async function buildInitialCase(mode: InitialCase): Promise<MintResult> {
        const tree = freshTree();
        const oldLeaf = tree.getLeaf(0);
        const updated = tree.updateLeaf({ ...oldLeaf, isMined: true }, 0);
        const merkle = tree.getMerklePath(mode === 'otherLeaf' ? 1 : 0);
        const proof = [...merkle.neighbor] as MerkleProof;
        const proofNodePos = [...merkle.neighborType] as ProofNodePos;
        if (mode === 'forged') {
            const node = Buffer.from(proof[0], 'hex');
            node[0] ^= 1;
            proof[0] = node.toString('hex');
        }
        const nextMerkleRoot = rootAfterUpdate(initialMinterUtxo.state, oldLeaf.commitScript, proof, proofNodePos);
        const result = await mintWithProof({
            minterUtxo: initialMinterUtxo,
            spentMinterTxHex: revealTxHex,
            spentMinterPreTxHex: genesisTxHex,
            commitLocalId: 0,
            proof,
            proofNodePos,
            nextMerkleRoot,
            tree,
        });
        result.controlMerkleRoot = updated.merkleRoot;
        return result;
    }

    async function buildReusedLeafCase(): Promise<{ first: MintResult; second: MintResult }> {
        const first = await buildInitialCase('control');
        const minterUtxo: CAT721OpenMinterUtxo = { ...first.nextMinter.utxo!, state: first.nextMinter.state! };
        const merkle = first.tree.getMerklePath(0);
        const proof = merkle.neighbor as MerkleProof;
        const proofNodePos = merkle.neighborType as ProofNodePos;
        const nextMerkleRoot = rootAfterUpdate(
            minterUtxo.state,
            first.tree.getLeaf(0).commitScript,
            proof,
            proofNodePos,
        );
        const second = await mintWithProof({
            minterUtxo,
            spentMinterTxHex: first.mintTx.extractTransaction().toHex(),
            spentMinterPreTxHex: revealTxHex,
            commitLocalId: 0,
            proof,
            proofNodePos,
            nextMerkleRoot,
            tree: first.tree,
        });
        return { first, second };
    }

    function expectRootBytes(psbt: ExtPsbt): void {
        expect(uint8ArrayToHex(psbt.txOutputs[0].script)).to.equal(uint8ArrayToHex(psbt.stateHashRootScript));
    }

    it('control: a valid proof verifies with independently computed outputs', async function () {
        this.timeout(120_000);
        const mint = await buildInitialCase('control');
        expect(mint.nextMerkleRoot).to.equal(mint.controlMerkleRoot);
        expectAllInputsVerify(mint.mintTx);
        expectRootBytes(mint.mintTx);
        const expectedMinter = new CAT721OpenMinterCovenant(collectionId, metadata, {
            nftScript: initialMinterUtxo.state.nftScript,
            merkleRoot: mint.controlMerkleRoot!,
            nextLocalId: 1n,
        });
        const expectedNft = new CAT721Covenant(initialMinter.address, { ownerAddr: receiver, localId: 0n });
        expect(uint8ArrayToHex(mint.mintTx.txOutputs[1].script)).to.equal(expectedMinter.lockingScript.toHex());
        expect(uint8ArrayToHex(mint.mintTx.txOutputs[2].script)).to.equal(expectedNft.lockingScript.toHex());
        expect(mint.mintTx.getTxoStateHashes()[0]).to.equal(expectedMinter.stateHash);
        expect(mint.mintTx.getTxoStateHashes()[1]).to.equal(CAT721.stateHash({ ownerAddr: receiver, localId: 0n }));
    });

    it('rejects a forged proof node', async function () {
        this.timeout(120_000);
        const mint = await buildInitialCase('forged');
        expectRootBytes(mint.mintTx);
        expectInputRejectedByVm(mint.mintTx, 0, 'SCRIPT_ERR_EQUALVERIFY');
    });

    it('rejects a proof borrowed from another leaf', async function () {
        this.timeout(120_000);
        const mint = await buildInitialCase('otherLeaf');
        expectRootBytes(mint.mintTx);
        expectInputRejectedByVm(mint.mintTx, 0, 'SCRIPT_ERR_EQUALVERIFY');
    });

    it('rejects reuse of an already mined leaf and its updated path', async function () {
        this.timeout(120_000);
        const { first, second } = await buildReusedLeafCase();
        expectAllInputsVerify(first.mintTx);
        expectRootBytes(second.mintTx);
        expectInputRejectedByVm(second.mintTx, 0, 'SCRIPT_ERR_EQUALVERIFY');
    });
});
