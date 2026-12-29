import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import {
    ExtPsbt,
    PubKey,
    Ripemd160,
    Witness,
    getBackTraceInfo,
    hexToUint8Array,
    toXOnly,
    uint8ArrayToHex,
} from '@scrypt-inc/scrypt-ts-btc';
import { LEAF_VERSION_TAPSCRIPT, Psbt, psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import {
    CAT721,
    CAT721ClosedMinter,
    CAT721Covenant,
    CAT721OpenMinter,
    CAT721OpenMinterCovenant,
    CAT721OpenMinterMerkleTreeData,
    CAT721OpenMinterUtxo,
    HEIGHT,
    MerkleProof,
    OpenMinterCat721Meta,
    Postage,
    ProofNodePos,
    deployNft,
    getCatNFTCommitScript,
    getDummyUtxo,
    isP2TR,
    pubKeyPrefix,
    satoshiToHex,
    scriptToP2tr,
    toTokenAddress,
} from '@pearl/cat-sdk';
import { createNft as createNftCommit } from '../../../../src/features/cat721/mint/cat721.js';
import { loadAllArtifacts } from '../utils';
import { testSigner } from '../../../utils/testSigner';
import { testChainProvider, testUtxoProvider } from '../../../utils/testProvider';
import { expectAllInputsVerify, expectInputRejectedByVm } from '../../../utils/verify-helpers';
import { TestNFTGenerater, type NFTClosedMinterUtxo } from '../../../utils/testNFTGenerater';
import { NFTClosedMinterCovenant } from '../../../utils/testNFT/nftClosedMinterCovenant';

const { witnessStackToScriptWitness } = psbtutils;

type ClosedContext = {
    minterUtxo: NFTClosedMinterUtxo;
    spentMinterTxHex: string;
    minterPreTxHex: string;
};

type OpenContext = {
    minterUtxo: CAT721OpenMinterUtxo;
    spentMinterTxHex: string;
    minterPreTxHex: string;
};

describe('T8: CAT721 minter numbering rules', () => {
    let address: string;
    let pubkey: string;
    let tokenReceiverAddr: string;
    let closedMetadata: { name: string; symbol: string; max: bigint; minterMd5: string; description: string };
    let closedCollectionId: string;
    let closedInitial: ClosedContext;
    let closedAfterFirst: ClosedContext;
    let openMetadata: OpenMinterCat721Meta;
    let openCollectionId: string;
    let openInitial: OpenContext;
    let openAfterFirst: OpenContext;

    before(async function () {
        this.timeout(180_000);
        loadAllArtifacts();
        address = await testSigner.getAddress();
        pubkey = await testSigner.getPublicKey();
        tokenReceiverAddr = Ripemd160(toTokenAddress(address));

        closedMetadata = { name: 't8-closed', symbol: 'T8C', max: 2n, minterMd5: '', description: '' };
        const closed = await TestNFTGenerater.init(closedMetadata);
        closedCollectionId = closed.deployInfo.collectionId;
        closedInitial = {
            minterUtxo: closed.minterUtxo,
            spentMinterTxHex: closed.deployInfo.revealTx.extractTransaction().toHex(),
            minterPreTxHex: closed.deployInfo.genesisTx.extractTransaction().toHex(),
        };
        closedAfterFirst = (await buildClosedMint(closedInitial, 0n)).next!;

        openMetadata = {
            name: 't8-open',
            symbol: 'T8O',
            max: 2n,
            premine: 0n,
            preminerAddr: tokenReceiverAddr as Ripemd160,
            minterMd5: '',
            description: '',
        };
        const open = await deployNft(
            testSigner,
            testUtxoProvider,
            testChainProvider,
            openMetadata,
            openTree(0n).merkleRoot,
            1,
        );
        openCollectionId = open.minter.collectionId;
        openInitial = {
            minterUtxo: { ...open.minter.utxo!, state: open.minter.state! },
            spentMinterTxHex: open.revealTx.extractTransaction().toHex(),
            minterPreTxHex: open.genesisTx.extractTransaction().toHex(),
        };
        openAfterFirst = (await buildOpenMint(openInitial, 0n)).next!;
    });

    function openTree(nextLocalId: bigint): CAT721OpenMinterMerkleTreeData {
        const leaves = [];
        for (let i = 0; i <= 2; i += 1) {
            const localId = BigInt(i);
            const commitScript = getCatNFTCommitScript(toXOnly(pubkey, isP2TR(address)), { localId });
            const { p2trLockingScript } = scriptToP2tr(Buffer.from(commitScript, 'hex'));
            leaves.push({ commitScript: p2trLockingScript, localId, isMined: localId < nextLocalId });
        }
        return new CAT721OpenMinterMerkleTreeData(leaves, HEIGHT);
    }

    async function buildClosedMint(context: ClosedContext, nftLocalId: bigint, forceNext = false) {
        const state = context.minterUtxo.state;
        const boundMinter = new NFTClosedMinterCovenant(
            address,
            closedCollectionId,
            closedMetadata.max,
            state,
        ).bindToUtxo(context.minterUtxo);
        const nextState = { ...state, nextLocalId: state.nextLocalId + 1n };
        const hasNext = forceNext || nextState.nextLocalId < state.maxLocalId;
        const nft = new CAT721Covenant(boundMinter.address, { ownerAddr: tokenReceiverAddr, localId: nftLocalId });
        const psbt = new ExtPsbt();
        if (hasNext) psbt.addCovenantOutput(boundMinter.next(nextState), Postage.MINTER_POSTAGE);
        psbt.addCovenantOutput(nft, Postage.NFT_POSTAGE)
            .addCovenantInput(boundMinter)
            .spendUTXO([getDummyUtxo(address)])
            .change(address, 0);

        let contractRef: CAT721ClosedMinter;
        let witness: Witness;
        const invoke = (contract: CAT721ClosedMinter, curPsbt: ExtPsbt): void => {
            contract.mint(
                nft.state,
                isP2TR(address) ? '' : pubKeyPrefix(pubkey),
                PubKey(toXOnly(pubkey, isP2TR(address))),
                curPsbt.getSig(0, { address }),
                satoshiToHex(BigInt(Postage.MINTER_POSTAGE)),
                satoshiToHex(BigInt(Postage.NFT_POSTAGE)),
                getBackTraceInfo(context.spentMinterTxHex, context.minterPreTxHex, 0),
            );
            contractRef = contract;
            witness = contract.methodCallToWitness();
        };
        psbt.updateCovenantInput(0, boundMinter, { invokeMethod: invoke });
        const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(Psbt.fromHex(signed));
        invoke(contractRef!, psbt);
        psbt.finalizeInput(0, () => ({ finalScriptWitness: witnessStackToScriptWitness(witness) }));
        for (let i = 1; i < psbt.txInputs.length; i += 1) psbt.finalizeInput(i);

        const hex = psbt.extractTransaction().toHex();
        const nftUtxo = { ...psbt.getStatefulCovenantUtxo(hasNext ? 2 : 1), state: nft.state };
        const next = hasNext
            ? {
                  minterUtxo: { ...psbt.getStatefulCovenantUtxo(1), state: nextState },
                  spentMinterTxHex: hex,
                  minterPreTxHex: context.spentMinterTxHex,
              }
            : undefined;
        return { psbt, hex, nftUtxo, next };
    }

    async function buildOpenMint(context: OpenContext, nftLocalId: bigint, forceNext = false) {
        const state = context.minterUtxo.state;
        const minter = new CAT721OpenMinterCovenant(openCollectionId, openMetadata, state).bindToUtxo(
            context.minterUtxo,
        );
        const tree = openTree(state.nextLocalId);
        expect(tree.merkleRoot).to.equal(state.merkleRoot);
        const leafIndex = Number(state.nextLocalId);
        const oldLeaf = tree.getLeaf(leafIndex);
        const update = tree.updateLeaf({ ...oldLeaf, isMined: true }, leafIndex);
        const proof = tree.getMerklePath(leafIndex);
        const nextState = { ...state, merkleRoot: update.merkleRoot, nextLocalId: state.nextLocalId + 1n };
        const hasNext = forceNext || nextState.nextLocalId < openMetadata.max;
        const nft = new CAT721Covenant(minter.address, { ownerAddr: tokenReceiverAddr, localId: nftLocalId });

        const commit = await createNftCommit(
            testSigner,
            { contentType: '', contentBody: '', nftmetadata: { localId: state.nextLocalId } },
            [getDummyUtxo(address)],
            1,
        );
        const signedCommit = await testSigner.signPsbt(commit.commitPsbt.toHex(), commit.commitPsbt.psbtOptions());
        commit.commitPsbt.combine(Psbt.fromHex(signedCommit)).finalizeAllInputs();
        const commitUtxo = commit.commitPsbt.getUtxo(0);
        const feeUtxo = commit.commitPsbt.getChangeUTXO();

        const psbt = new ExtPsbt();
        if (hasNext) psbt.addCovenantOutput(minter.next(nextState), Postage.MINTER_POSTAGE);
        psbt.addCovenantOutput(nft, Postage.NFT_POSTAGE)
            .addCovenantInput(minter)
            .addInput({
                hash: commitUtxo.txId,
                index: commitUtxo.outputIndex,
                witnessUtxo: {
                    script: Buffer.from(commitUtxo.script, 'hex'),
                    value: BigInt(commitUtxo.satoshis),
                },
                tapLeafScript: [
                    {
                        leafVersion: LEAF_VERSION_TAPSCRIPT,
                        script: Buffer.from(commit.nftCommitScript),
                        controlBlock: Buffer.from(commit.cblock),
                    },
                ],
                finalizer: (self, inputIdx) => {
                    const sig = self.getSig(inputIdx, { address, disableTweakSigner: !isP2TR(address) });
                    return [hexToUint8Array(sig), commit.nftCommitScript, commit.cblock];
                },
            })
            .spendUTXO([feeUtxo])
            .change(address, 1);

        let contractRef: CAT721OpenMinter;
        let witness: Witness;
        const invoke = (contract: CAT721OpenMinter, curPsbt: ExtPsbt): void => {
            contract.mint(
                nft.state,
                proof.neighbor as MerkleProof,
                proof.neighborType as ProofNodePos,
                isP2TR(address) ? '' : pubKeyPrefix(pubkey),
                PubKey(toXOnly(pubkey, isP2TR(address))),
                curPsbt.getSig(0, { publicKey: pubkey }),
                satoshiToHex(BigInt(Postage.MINTER_POSTAGE)),
                satoshiToHex(BigInt(Postage.NFT_POSTAGE)),
                getBackTraceInfo(context.spentMinterTxHex, context.minterPreTxHex, 0),
            );
            contractRef = contract;
            witness = contract.methodCallToWitness();
        };
        psbt.updateCovenantInput(0, minter, { invokeMethod: invoke });
        const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(Psbt.fromHex(signed));
        invoke(contractRef!, psbt);
        psbt.finalizeInput(0, () => ({ finalScriptWitness: witnessStackToScriptWitness(witness) }));
        for (let i = 1; i < psbt.txInputs.length; i += 1) psbt.finalizeInput(i);

        const hex = psbt.extractTransaction().toHex();
        const nftUtxo = { ...psbt.getStatefulCovenantUtxo(hasNext ? 2 : 1), state: nft.state };
        const next = hasNext
            ? {
                  minterUtxo: { ...psbt.getStatefulCovenantUtxo(1), state: nextState },
                  spentMinterTxHex: hex,
                  minterPreTxHex: context.spentMinterTxHex,
              }
            : undefined;
        return { psbt, hex, nftUtxo, next };
    }

    function expectStateRootBytes(psbt: ExtPsbt): void {
        expect(uint8ArrayToHex(psbt.txOutputs[0].script)).to.equal(uint8ArrayToHex(psbt.stateHashRootScript));
    }

    it('closed control: sequential ids and the last legal mint verify with literal states', async function () {
        this.timeout(120_000);
        const first = await buildClosedMint(closedInitial, 0n);
        expectAllInputsVerify(first.psbt);
        expectStateRootBytes(first.psbt);
        expect(first.psbt.getTxoStateHashes()[0]).to.equal(
            CAT721ClosedMinter.stateHash({ ...closedInitial.minterUtxo.state, nextLocalId: 1n }),
        );
        expect(first.psbt.getTxoStateHashes()[1]).to.equal(
            CAT721.stateHash({ ownerAddr: tokenReceiverAddr, localId: 0n }),
        );
        const last = await buildClosedMint(closedAfterFirst, 1n);
        expectAllInputsVerify(last.psbt);
        expectStateRootBytes(last.psbt);
        expect(last.next).to.equal(undefined);
        expect(last.psbt.getTxoStateHashes()[0]).to.equal(
            CAT721.stateHash({ ownerAddr: tokenReceiverAddr, localId: 1n }),
        );
    });

    it('closed minter rejects a duplicate id on the VM', async function () {
        this.timeout(120_000);
        expectInputRejectedByVm((await buildClosedMint(closedAfterFirst, 0n)).psbt, 0, 'SCRIPT_ERR_NUMEQUALVERIFY');
    });

    it('closed minter rejects a skipped id on the VM', async function () {
        this.timeout(120_000);
        expectInputRejectedByVm((await buildClosedMint(closedInitial, 1n)).psbt, 0, 'SCRIPT_ERR_NUMEQUALVERIFY');
    });

    it('closed minter rejects an id above max on the VM', async function () {
        this.timeout(120_000);
        const predecessor = await buildClosedMint(closedAfterFirst, 1n, true);
        const overMax = await buildClosedMint(predecessor.next!, 2n);
        expectInputRejectedByVm(overMax.psbt, 0, 'SCRIPT_ERR_VERIFY');
    });

    it('open control: sequential ids and the last legal mint verify with literal states', async function () {
        this.timeout(120_000);
        const first = await buildOpenMint(openInitial, 0n);
        expectAllInputsVerify(first.psbt);
        expectStateRootBytes(first.psbt);
        expect(first.psbt.getTxoStateHashes()[0]).to.equal(
            CAT721OpenMinter.stateHash({ ...openInitial.minterUtxo.state, ...openAfterFirst.minterUtxo.state }),
        );
        expect(first.psbt.getTxoStateHashes()[1]).to.equal(
            CAT721.stateHash({ ownerAddr: tokenReceiverAddr, localId: 0n }),
        );
        const last = await buildOpenMint(openAfterFirst, 1n);
        expectAllInputsVerify(last.psbt);
        expectStateRootBytes(last.psbt);
        expect(last.next).to.equal(undefined);
        expect(last.psbt.getTxoStateHashes()[0]).to.equal(
            CAT721.stateHash({ ownerAddr: tokenReceiverAddr, localId: 1n }),
        );
    });

    it('open minter rejects a duplicate id on the VM', async function () {
        this.timeout(120_000);
        expectInputRejectedByVm((await buildOpenMint(openAfterFirst, 0n)).psbt, 0, 'SCRIPT_ERR_NUMEQUALVERIFY');
    });

    it('open minter rejects a skipped id on the VM', async function () {
        this.timeout(120_000);
        expectInputRejectedByVm((await buildOpenMint(openInitial, 1n)).psbt, 0, 'SCRIPT_ERR_NUMEQUALVERIFY');
    });

    it('open minter rejects an id above max on the VM', async function () {
        this.timeout(120_000);
        const predecessor = await buildOpenMint(openAfterFirst, 1n, true);
        const overMax = await buildOpenMint(predecessor.next!, 2n);
        expectInputRejectedByVm(overMax.psbt, 0, 'SCRIPT_ERR_VERIFY');
    });
});
