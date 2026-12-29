/**
 * Self-tests for the shared verify helpers, so the helpers
 * themselves can go red. Each case maps to a guard in verify-helpers.ts —
 * reverting that guard turns its test red (covered by a negative case).
 */
import * as dotenv from 'dotenv';
dotenv.config();

import { expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';
import { ExtPsbt } from '@scrypt-inc/scrypt-ts-btc';
import { addrToP2trLockingScript, ClosedMinterCat20Meta, Postage } from '@pearl/cat-sdk';
import { deployClosedMinterToken, loadAllArtifacts, mintClosedMinterToken } from '../features/cat20/utils';
import { expectAllInputsVerify, expectInputRejectedByVm } from './verify-helpers';

use(chaiAsPromised);

/**
 * A generic broken tx: clone the verified mint tx and flip one byte of the
 * minter input's final witness — the signature no longer matches, so the
 * interpreter itself rejects input 0 (the same shape every T1+ "rejected"
 * case produces, whatever contract check it trips).
 */
function withCorruptedWitness(psbt: ExtPsbt): ExtPsbt {
    const broken = ExtPsbt.fromHex(psbt.toHex());
    const witness = broken.data.inputs[0].finalScriptWitness;
    if (witness === undefined) throw new Error('setup: no finalScriptWitness to corrupt');
    witness[witness.length - 1] ^= 0xff;
    return broken;
}

describe('verify helpers', () => {
    let mintTx: ExtPsbt;
    let metadata: ClosedMinterCat20Meta;

    before(async function () {
        this.timeout(180_000);
        loadAllArtifacts();
        metadata = { name: 'vh', symbol: 'VH', decimals: 0, minterMd5: '' };
        const { revealTx, tokenId, tokenAddr, minterAddr } = await deployClosedMinterToken(metadata);
        const ftMinterUtxo = {
            txId: revealTx.extractTransaction().getId(),
            outputIndex: 1,
            script: addrToP2trLockingScript(minterAddr),
            satoshis: Postage.MINTER_POSTAGE,
            txHashPreimage: revealTx.txHashPreimage(),
            txoStateHashes: revealTx.getTxoStateHashes(),
            state: { tokenScript: addrToP2trLockingScript(tokenAddr) },
        };
        const mint = await mintClosedMinterToken(ftMinterUtxo as never, tokenId, metadata, 100n as never, true);
        mintTx = mint.mintTx as ExtPsbt;
    });

    it('a genuinely verified tx passes expectAllInputsVerify', () => {
        expect(() => expectAllInputsVerify(mintTx)).to.not.throw();
    });

    it('a corrupted witness fails expectAllInputsVerify and names the input', () => {
        const broken = withCorruptedWitness(mintTx);
        expect(() => expectAllInputsVerify(broken)).to.throw(/input 0 fails the interpreter/);
    });

    it('a valid tx through expectInputRejectedByVm throws "verified" (never a green reject)', () => {
        expect(() => expectInputRejectedByVm(mintTx, 0, /anything/)).to.throw(/was expected to fail the interpreter but verified/);
    });

    it('a reason mismatch throws with the unexpected reason surfaced', () => {
        const broken = withCorruptedWitness(mintTx);
        expect(() => expectInputRejectedByVm(broken, 0, 'definitely-not-the-rejection-reason')).to.throw(/UNEXPECTED reason/);
    });

    it('an unfinalized psbt is a SETUP error, not a rejection', () => {
        const unfinalized = ExtPsbt.fromHex(mintTx.toHex());
        for (const input of unfinalized.data.inputs) {
            input.finalScriptWitness = undefined;
        }
        expect(() => expectInputRejectedByVm(unfinalized, 0, /x/)).to.throw(/setup error: the psbt is not finalized/);
    });

    it('an out-of-range input index is a SETUP error, not a rejection', () => {
        const index = mintTx.txInputs.length + 7;
        expect(() => expectInputRejectedByVm(mintTx, index, /x/)).to.throw(/setup error: input index .* out of range/);
    });
});
