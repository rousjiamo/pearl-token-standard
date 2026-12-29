/**
 * Open-minter amount rules: the per-mint limit, total remaining
 * count, and next-minter remaining count are enforced by the VM. Exact-limit
 * and last-legal-mint controls pass and pin output state to output-0 bytes.
 */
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
    toByteString,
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
    satoshiToHex,
    toTokenAddress,
} from '../src';
import { deployToken, loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { testUtxoProvider } from './utils/testProvider';
import { expectAllInputsVerify, expectInputRejectedByVm } from './utils/verify-helpers';

const { witnessStackToScriptWitness } = psbtutils;

type MintCase = {
    remainingCount: bigint;
    nextRemainingCounts: [bigint, bigint];
    tokenAmount: bigint;
};

describe('CAT20 open-minter amount rules', () => {
    let address: string;
    let tokenReceiverAddr: Ripemd160;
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
        tokenReceiverAddr = Ripemd160(toTokenAddress(address));
        metadata = {
            name: 't3',
            symbol: 'T3',
            decimals: 0,
            max: 3000n,
            limit: 1000n,
            premine: 0n,
            preminerAddr: tokenReceiverAddr,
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

    function minterWithState(remainingCount: bigint): { utxo: CAT20OpenMinterUtxo; txHex: string } {
        const state = { tokenScript: addrToP2trLockingScript(tokenAddr), hasMintedBefore: true, remainingCount };
        const psbt = new ExtPsbt()
            .spendUTXO([initialMinterUtxo])
            .addCovenantOutput(new CAT20OpenMinterCovenant(tokenId, metadata, state), Postage.MINTER_POSTAGE)
            .seal();
        return {
            utxo: { ...psbt.getStatefulCovenantUtxo(1), state } as CAT20OpenMinterUtxo,
            txHex: psbt.unsignedTx.toHex(),
        };
    }

    async function buildMint(input: MintCase): Promise<ExtPsbt> {
        const previous = minterWithState(input.remainingCount);
        const minter = new CAT20OpenMinterCovenant(tokenId, metadata, previous.utxo.state).bindToUtxo(previous.utxo);
        const token = new CAT20Covenant(minterAddr, { ownerAddr: tokenReceiverAddr, amount: input.tokenAmount });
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

        let minterContract: CAT20OpenMinter;
        let witness: Witness;
        const invoke = (contract: CAT20OpenMinter, curPsbt: ExtPsbt): void => {
            contract.mint(
                token.state,
                input.nextRemainingCounts as FixedArray<bigint, 2>,
                '',
                '' as PubKey,
                '' as Sig,
                satoshiToHex(BigInt(Postage.MINTER_POSTAGE)),
                satoshiToHex(BigInt(Postage.TOKEN_POSTAGE)),
                getBackTraceInfo(previous.txHex, revealTxHex, 0),
            );
            minterContract = contract;
            witness = contract.methodCallToWitness();
        };
        psbt.updateCovenantInput(0, minter, { invokeMethod: invoke });
        const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(Psbt.fromHex(signed));
        invoke(minterContract!, psbt);
        for (let i = 1; i < psbt.txInputs.length; i += 1) psbt.finalizeInput(i);
        psbt.finalizeInput(0, () => ({ finalScriptWitness: witnessStackToScriptWitness(witness) }));
        return psbt;
    }

    function expectRootBytes(psbt: ExtPsbt): void {
        expect(uint8ArrayToHex(psbt.txOutputs[0].script)).to.equal(uint8ArrayToHex(psbt.stateHashRootScript));
    }

    it('control: the exact per-mint limit verifies and pins next-minter and token state to output-0 bytes', async function () {
        this.timeout(120_000);
        const mint = await buildMint({ remainingCount: 2n, nextRemainingCounts: [1n, 0n], tokenAmount: 1000n });
        expectAllInputsVerify(mint);
        expectRootBytes(mint);
        const nextMinter = new CAT20OpenMinterCovenant(tokenId, metadata, {
            tokenScript: addrToP2trLockingScript(tokenAddr),
            hasMintedBefore: true,
            remainingCount: 1n,
        });
        expect(mint.getTxoStateHashes()[0]).to.equal(nextMinter.stateHash);
        expect(mint.getTxoStateHashes()[1]).to.equal(CAT20.stateHash({ ownerAddr: tokenReceiverAddr, amount: 1000n }));
    });

    it('control: the last legal mint verifies and pins token state to output-0 bytes', async function () {
        this.timeout(120_000);
        const mint = await buildMint({ remainingCount: 1n, nextRemainingCounts: [0n, 0n], tokenAmount: 1000n });
        expectAllInputsVerify(mint);
        expectRootBytes(mint);
        expect(mint.getTxoStateHashes()[0]).to.equal(CAT20.stateHash({ ownerAddr: tokenReceiverAddr, amount: 1000n }));
    });

    it('rejects minting above the per-mint limit', async function () {
        this.timeout(120_000);
        const mint = await buildMint({ remainingCount: 2n, nextRemainingCounts: [1n, 0n], tokenAmount: 1001n });
        expectInputRejectedByVm(mint, 0, 'SCRIPT_ERR_NUMEQUALVERIFY');
    });

    it('rejects minting after the total remaining count is exhausted', async function () {
        this.timeout(120_000);
        const mint = await buildMint({ remainingCount: 0n, nextRemainingCounts: [0n, 0n], tokenAmount: 1000n });
        expectInputRejectedByVm(mint, 0, 'SCRIPT_ERR_NUMEQUALVERIFY');
    });

    it('rejects a next minter whose remaining count is inflated', async function () {
        this.timeout(120_000);
        const mint = await buildMint({ remainingCount: 2n, nextRemainingCounts: [3n, 0n], tokenAmount: 1000n });
        expectInputRejectedByVm(mint, 0, 'SCRIPT_ERR_NUMEQUALVERIFY');
    });
});
