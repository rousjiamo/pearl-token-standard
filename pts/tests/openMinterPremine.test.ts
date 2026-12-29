/**
 * Open-minter premine rules: correct premine and the following
 * general mint pass; over-premine, non-preminer signatures, post-signature
 * owner tampering, and a second premine must be rejected by the VM.
 */
import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import {
    DefaultSigner,
    ExtPsbt,
    PubKey,
    Ripemd160,
    Sig,
    Witness,
    getBackTraceInfo,
    uint8ArrayToHex,
    type FixedArray,
} from '@scrypt-inc/scrypt-ts-btc';
import { Psbt, psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import {
    addrToP2trLockingScript,
    CAT20,
    CAT20Covenant,
    CAT20OpenMinter,
    CAT20OpenMinterCovenant,
    CAT20OpenMinterUtxo,
    OpenMinterCat20Meta,
    Postage,
    catToXOnly,
    isP2TR,
    pubKeyPrefix,
    satoshiToHex,
    toTokenAddress,
} from '../src';
import { deployToken, loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { testUtxoProvider } from './utils/testProvider';
import { expectAllInputsVerify, expectInputRejectedByVm } from './utils/verify-helpers';

const { witnessStackToScriptWitness } = psbtutils;
const otherSigner = new DefaultSigner();

type PremineCase = {
    hasMintedBefore: boolean;
    remainingCount: bigint;
    nextRemainingCounts: [bigint, bigint];
    tokenAmount: bigint;
    tokenOwner?: string;
    wrongPreminerKey?: boolean;
};

describe('CAT20 open-minter premine rules', () => {
    let address: string;
    let pubkey: string;
    let preminerAddr: Ripemd160;
    let otherAddr: Ripemd160;
    let otherPubkey: string;
    let otherAddress: string;
    let metadata: OpenMinterCat20Meta;
    let tokenId: string;
    let tokenAddr: string;
    let minterAddr: string;
    let revealTxHex: string;
    let initialMinterUtxo: CAT20OpenMinterUtxo;

    before(async function () {
        this.timeout(180_000);
        loadAllArtifacts();
        address = await testSigner.getAddress();
        pubkey = await testSigner.getPublicKey();
        preminerAddr = Ripemd160(toTokenAddress(address));
        otherAddr = Ripemd160(`0014${'11'.repeat(20)}`);
        otherPubkey = await otherSigner.getPublicKey();
        otherAddress = await otherSigner.getAddress();
        metadata = {
            name: 't4',
            symbol: 'T4',
            decimals: 0,
            max: 5000n,
            limit: 1000n,
            premine: 2000n,
            preminerAddr,
            minterMd5: '',
        };
        const deploy = await deployToken(metadata);
        tokenId = deploy.tokenId;
        tokenAddr = deploy.tokenAddr;
        minterAddr = deploy.minterAddr;
        revealTxHex = deploy.revealTx.extractTransaction().toHex();
        initialMinterUtxo = {
            txId: deploy.revealTx.extractTransaction().getId(),
            outputIndex: 1,
            script: addrToP2trLockingScript(minterAddr),
            satoshis: Postage.MINTER_POSTAGE,
            txHashPreimage: deploy.revealTx.txHashPreimage(),
            txoStateHashes: deploy.revealTx.getTxoStateHashes(),
            state: { tokenScript: addrToP2trLockingScript(tokenAddr), hasMintedBefore: false, remainingCount: 3n },
        };
    });

    function minterWithState(hasMintedBefore: boolean, remainingCount: bigint): { utxo: CAT20OpenMinterUtxo; txHex: string } {
        const state = { tokenScript: addrToP2trLockingScript(tokenAddr), hasMintedBefore, remainingCount };
        const psbt = new ExtPsbt()
            .spendUTXO([initialMinterUtxo])
            .addCovenantOutput(new CAT20OpenMinterCovenant(tokenId, metadata, state), Postage.MINTER_POSTAGE)
            .seal();
        return { utxo: { ...psbt.getStatefulCovenantUtxo(1), state } as CAT20OpenMinterUtxo, txHex: psbt.unsignedTx.toHex() };
    }

    async function buildMintWithSig(input: PremineCase, signatureOverride?: Sig): Promise<{ mint: ExtPsbt; premineSig: Sig }> {
        const previous = minterWithState(input.hasMintedBefore, input.remainingCount);
        const minter = new CAT20OpenMinterCovenant(tokenId, metadata, previous.utxo.state).bindToUtxo(previous.utxo);
        const token = new CAT20Covenant(minterAddr, { ownerAddr: input.tokenOwner ?? preminerAddr, amount: input.tokenAmount });
        const psbt = new ExtPsbt();
        for (const remainingCount of input.nextRemainingCounts) {
            if (remainingCount > 0n) {
                psbt.addCovenantOutput(
                    new CAT20OpenMinterCovenant(tokenId, metadata, {
                        tokenScript: addrToP2trLockingScript(tokenAddr),
                        hasMintedBefore: true,
                        remainingCount,
                    }),
                    Postage.MINTER_POSTAGE,
                );
            }
        }
        psbt.addCovenantOutput(token, Postage.TOKEN_POSTAGE).addCovenantInput(minter);
        psbt.spendUTXO((await testUtxoProvider.getUtxos(address)).slice(0, 3)).change(address, 1);

        const signaturePubkey = input.wrongPreminerKey === true ? otherPubkey : pubkey;
        let premineSig = '' as Sig;
        let minterContract: CAT20OpenMinter;
        let witness: Witness;
        const invoke = (contract: CAT20OpenMinter, curPsbt: ExtPsbt): void => {
            const needsPreminer = !input.hasMintedBefore;
            const signature = needsPreminer
                ? (signatureOverride ?? (curPsbt.getSig(0, { publicKey: signaturePubkey }) as Sig))
                : ('' as Sig);
            premineSig = signature;
            contract.mint(
                token.state,
                input.nextRemainingCounts as FixedArray<bigint, 2>,
                needsPreminer && !isP2TR(address) ? pubKeyPrefix(signaturePubkey) : '',
                (needsPreminer ? catToXOnly(signaturePubkey, isP2TR(address)) : '') as PubKey,
                signature,
                satoshiToHex(BigInt(Postage.MINTER_POSTAGE)),
                satoshiToHex(BigInt(Postage.TOKEN_POSTAGE)),
                getBackTraceInfo(previous.txHex, revealTxHex, 0),
            );
            minterContract = contract;
            witness = contract.methodCallToWitness();
        };
        psbt.updateCovenantInput(0, minter, { invokeMethod: invoke });
        const signed = input.wrongPreminerKey === true
            ? await testSigner.signPsbt(
                await otherSigner.signPsbt(psbt.seal().toHex(), { ...psbt.psbtOptions(), toSignInputs: [{ index: 0, address: otherAddress }] }),
                psbt.psbtOptions(),
            )
            : await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(Psbt.fromHex(signed));
        invoke(minterContract!, psbt);
        for (let i = 1; i < psbt.txInputs.length; i += 1) psbt.finalizeInput(i);
        psbt.finalizeInput(0, () => ({ finalScriptWitness: witnessStackToScriptWitness(witness) }));
        return { mint: psbt, premineSig };
    }

    async function buildMint(input: PremineCase): Promise<ExtPsbt> {
        return (await buildMintWithSig(input)).mint;
    }

    function expectRootBytes(psbt: ExtPsbt): void {
        expect(uint8ArrayToHex(psbt.txOutputs[0].script)).to.equal(uint8ArrayToHex(psbt.stateHashRootScript));
    }

    it('control: exact premine and the following general mint verify with output-0 state bytes', async function () {
        this.timeout(120_000);
        const premine = await buildMint({ hasMintedBefore: false, remainingCount: 3n, nextRemainingCounts: [3n, 0n], tokenAmount: 2000n });
        expectAllInputsVerify(premine);
        expectRootBytes(premine);
        expect(premine.getTxoStateHashes()[0]).to.equal(
            new CAT20OpenMinterCovenant(tokenId, metadata, { tokenScript: addrToP2trLockingScript(tokenAddr), hasMintedBefore: true, remainingCount: 3n }).stateHash,
        );
        expect(premine.getTxoStateHashes()[1]).to.equal(CAT20.stateHash({ ownerAddr: preminerAddr, amount: 2000n }));

        const general = await buildMint({ hasMintedBefore: true, remainingCount: 3n, nextRemainingCounts: [2n, 0n], tokenAmount: 1000n });
        expectAllInputsVerify(general);
        expectRootBytes(general);
        expect(general.getTxoStateHashes()[1]).to.equal(CAT20.stateHash({ ownerAddr: preminerAddr, amount: 1000n }));
    });

    it('rejects a premine amount above the configured value', async function () {
        this.timeout(120_000);
        const mint = await buildMint({ hasMintedBefore: false, remainingCount: 3n, nextRemainingCounts: [3n, 0n], tokenAmount: 2001n });
        expectInputRejectedByVm(mint, 0, 'SCRIPT_ERR_NUMEQUALVERIFY');
    });

    it('preminer may direct premine to any owner with their own signature', async function () {
        this.timeout(120_000);
        const mint = await buildMint({ hasMintedBefore: false, remainingCount: 3n, nextRemainingCounts: [3n, 0n], tokenAmount: 2000n, tokenOwner: otherAddr });
        expectAllInputsVerify(mint);
        expectRootBytes(mint);
        expect(mint.getTxoStateHashes()[1]).to.equal(CAT20.stateHash({ ownerAddr: otherAddr, amount: 2000n }));
    });

    it('rejects premine signed by a non-preminer key', async function () {
        this.timeout(120_000);
        const mint = await buildMint({ hasMintedBefore: false, remainingCount: 3n, nextRemainingCounts: [3n, 0n], tokenAmount: 2000n, wrongPreminerKey: true });
        expectInputRejectedByVm(mint, 0, 'SCRIPT_ERR_EQUALVERIFY');
    });

    it('rejects a non-preminer signature under the preminer pubkey', async function () {
        this.timeout(120_000);
        const wrongKey = await buildMintWithSig({ hasMintedBefore: false, remainingCount: 3n, nextRemainingCounts: [3n, 0n], tokenAmount: 2000n, wrongPreminerKey: true });
        const mint = await buildMintWithSig({ hasMintedBefore: false, remainingCount: 3n, nextRemainingCounts: [3n, 0n], tokenAmount: 2000n }, wrongKey.premineSig);
        expect(mint.premineSig).to.equal(wrongKey.premineSig);
        expectInputRejectedByVm(mint.mint, 0, 'SCRIPT_ERR_SCHNORR_SIG');
    });

    it('rejects an output owner changed after signing', async function () {
        this.timeout(120_000);
        const honest = await buildMintWithSig({ hasMintedBefore: false, remainingCount: 3n, nextRemainingCounts: [3n, 0n], tokenAmount: 2000n });
        const tampered = await buildMintWithSig(
            { hasMintedBefore: false, remainingCount: 3n, nextRemainingCounts: [3n, 0n], tokenAmount: 2000n, tokenOwner: otherAddr },
            honest.premineSig,
        );
        expect(honest.premineSig).not.to.equal('');
        expect(tampered.premineSig).to.equal(honest.premineSig);
        expect(tampered.mint.unsignedTx.getId()).not.to.equal(honest.mint.unsignedTx.getId());
        expectRootBytes(tampered.mint);
        expectInputRejectedByVm(tampered.mint, 0, 'SCRIPT_ERR_SCHNORR_SIG');
    });

    it('rejects a second premine after hasMintedBefore is already true', async function () {
        this.timeout(120_000);
        const mint = await buildMint({ hasMintedBefore: true, remainingCount: 3n, nextRemainingCounts: [2n, 0n], tokenAmount: 2000n });
        expectInputRejectedByVm(mint, 0, 'SCRIPT_ERR_NUMEQUALVERIFY');
    });
});
