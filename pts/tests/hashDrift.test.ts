/**
 * Backtrace data must match the actual token ancestry. A wrong
 * previous transaction, a changed prev-prev input script, or a wrong output
 * index is rejected by the VM, while the identical honest spend verifies.
 */
import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import {
    ExtPsbt,
    PubKey,
    Ripemd160,
    Witness,
    fill,
    getBackTraceInfo,
    toByteString,
    uint8ArrayToHex,
    STATE_OUTPUT_COUNT_MAX,
    TX_INPUT_COUNT_MAX,
    type BacktraceInfo,
} from '@scrypt-inc/scrypt-ts-btc';
import { Psbt, psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import {
    CAT20,
    CAT20Covenant,
    CAT20Guard1TokenType,
    CAT20Guard2TokenTypes,
    CAT20State,
    CAT721,
    CAT721Covenant,
    CAT721Guard,
    CAT721State,
    Postage,
    catToXOnly,
    getDummyUtxo,
    isP2TR,
    pubKeyPrefix,
    toTokenAddress,
    unlockCAT20Guard,
} from '../src';
import { loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { createFt, type TestFt } from './utils/testFTGenerater';
import { createNft, type TestNft } from './utils/testNFTGenerater';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';
import { expectAllInputsVerify, expectInputRejectedByVm } from './utils/verify-helpers';

const { witnessStackToScriptWitness } = psbtutils;

type Drift = 'none' | 'prevTxId' | 'prevPrevInputScript' | 'outputIndex';
type Trace = { prevTxHex: string; prevPrevTxHex: string; prevTxInput: number };

function backtraceFor(trace: Trace, drift: Drift): BacktraceInfo {
    if (drift === 'prevTxId') return getBackTraceInfo(trace.prevPrevTxHex, trace.prevPrevTxHex, trace.prevTxInput);
    const info = getBackTraceInfo(trace.prevTxHex, trace.prevPrevTxHex, trace.prevTxInput);
    if (drift === 'prevPrevInputScript') {
        const inputs = info.prevPrevTxPreimage.inputList;
        // Swap two real outpoints: the preimage stays structurally valid, but
        // its txid no longer matches the ancestor named by prevTxInput.
        expect(inputs.length).to.be.greaterThan(1);
        expect(inputs[0].length).to.equal(82);
        expect(inputs[1].length).to.equal(82);
        [inputs[0], inputs[1]] = [inputs[1], inputs[0]];
    }
    if (drift === 'outputIndex') {
        info.prevTxInput.prevOutputIndexVal = info.prevTxInput.prevOutputIndexVal === 0n ? 1n : 0n;
    }
    return info;
}

describe('token backtrace hash drift', () => {
    let address: string;
    let pubkey: string;
    let tokenReceiverAddr: string;
    let ft: TestFt;
    let nft: TestNft;

    before(async function () {
        this.timeout(180_000);
        loadAllArtifacts();
        address = await testSigner.getAddress();
        pubkey = await testSigner.getPublicKey();
        tokenReceiverAddr = Ripemd160(toTokenAddress(address));
        ft = await createFt([1000n], address, 'hashdrift');
        nft = await createNft('hashdrift', 1, address);
    });

    function ownerArgs(inputIndex: number, curPsbt: ExtPsbt) {
        return {
            userPubKeyPrefix: isP2TR(address) ? '' : pubKeyPrefix(pubkey),
            userXOnlyPubKey: PubKey(catToXOnly(pubkey, isP2TR(address))),
            userSig: curPsbt.getSig(inputIndex, { address }),
            contractInputIndexVal: -1n,
        };
    }

    async function buildCat20Spend(drift: Drift): Promise<ExtPsbt> {
        const traced = ft.tracedUtxos[0];
        const token = traced.token;
        const { guard, outputTokens } = CAT20Covenant.createTransferGuard(
            [{ token, inputIndex: 0 }],
            [{ address: tokenReceiverAddr, amount: 1000n, outputIndex: 1 }],
            { address: tokenReceiverAddr },
            tokenReceiverAddr,
        );
        const guardPsbt = new ExtPsbt().spendUTXO(getDummyUtxo(address)).addCovenantOutput(guard, 1e8);
        const signedGuard = await testSigner.signPsbt(guardPsbt.seal().toHex(), guardPsbt.psbtOptions());
        guardPsbt.combine(Psbt.fromHex(signedGuard)).finalizeAllInputs();
        guard.bindToUtxo(guardPsbt.getStatefulCovenantUtxo(1));

        const outputToken = outputTokens[0]!;
        const psbt = new ExtPsbt()
            .addCovenantInput(token)
            .addCovenantInput(guard, guard.selectedAlias)
            .addCovenantOutput(outputToken, Postage.TOKEN_POSTAGE)
            .change(address, 0);
        const witnesses: Witness[] = [];
        let tokenContract: CAT20;
        let guardContract: { methodCallToWitness(): Witness };
        const tokenInvoke = (contract: CAT20, curPsbt: ExtPsbt): void => {
            contract.unlock(ownerArgs(0, curPsbt), guard.state, 1n, backtraceFor(traced.trace, drift));
            tokenContract = contract;
            witnesses[0] = contract.methodCallToWitness();
        };
        const guardInvoke = (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, curPsbt: ExtPsbt): void => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(curPsbt.txOutputs.slice(1).map((output) => toByteString(uint8ArrayToHex(output.script))), ownerAddrOrScripts, 0);
            applyArray([outputToken.state.ownerAddr], ownerAddrOrScripts, 0);
            const amounts = fill(0n, STATE_OUTPUT_COUNT_MAX);
            applyArray([1000n], amounts, 0);
            const scriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([0n], scriptIndexes, 0);
            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(getOutputSatoshisList(psbt).slice(1), outputSatoshis, 0);
            const states = fill<CAT20State, typeof TX_INPUT_COUNT_MAX>({ ownerAddr: '', amount: 0n }, TX_INPUT_COUNT_MAX);
            states[0] = token.state;
            unlockCAT20Guard(contract, ownerAddrOrScripts, amounts, scriptIndexes, outputSatoshis, states, BigInt(curPsbt.txOutputs.length - 1), ownerArgs(1, curPsbt));
            guardContract = contract;
            witnesses[1] = contract.methodCallToWitness();
        };
        psbt.updateCovenantInput(0, token, { invokeMethod: tokenInvoke });
        psbt.updateCovenantInput(1, guard, { contractAlias: guard.selectedAlias, invokeMethod: guardInvoke });
        const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(Psbt.fromHex(signed));
        tokenInvoke(tokenContract!, psbt);
        guardInvoke(guardContract as never, psbt);
        for (let i = 0; i <= 1; i += 1) {
            psbt.finalizeInput(i, () => ({ finalScriptWitness: witnessStackToScriptWitness(witnesses[i]) }));
        }
        return psbt;
    }

    async function buildCat721Spend(drift: Drift): Promise<ExtPsbt> {
        const traced = nft.tracedUtxos[0];
        const token = traced.nft;
        const { guard, outputNfts } = CAT721Covenant.createTransferGuard(
            [{ nft: token, inputIndex: 0 }],
            [{ address: tokenReceiverAddr, outputIndex: 1 }],
        );
        const guardPsbt = new ExtPsbt().spendUTXO(getDummyUtxo(address)).addCovenantOutput(guard, 1e8);
        const signedGuard = await testSigner.signPsbt(guardPsbt.seal().toHex(), guardPsbt.psbtOptions());
        guardPsbt.combine(Psbt.fromHex(signedGuard)).finalizeAllInputs();
        guard.bindToUtxo(guardPsbt.getStatefulCovenantUtxo(1));

        const outputNft = outputNfts[0]!;
        const psbt = new ExtPsbt().addCovenantInput(token).addCovenantInput(guard).addCovenantOutput(outputNft, Postage.NFT_POSTAGE).change(address, 0);
        const witnesses: Witness[] = [];
        let tokenContract: CAT721;
        let guardContract: CAT721Guard;
        const tokenInvoke = (contract: CAT721, curPsbt: ExtPsbt): void => {
            contract.unlock(ownerArgs(0, curPsbt), guard.state, 1n, backtraceFor(traced.trace, drift));
            tokenContract = contract;
            witnesses[0] = contract.methodCallToWitness();
        };
        const guardInvoke = (contract: CAT721Guard, curPsbt: ExtPsbt): void => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(curPsbt.txOutputs.slice(1).map((output) => toByteString(uint8ArrayToHex(output.script))), ownerAddrOrScripts, 0);
            applyArray([outputNft.state.ownerAddr], ownerAddrOrScripts, 0);
            const localIds = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([outputNft.state.localId], localIds, 0);
            const scriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([0n], scriptIndexes, 0);
            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(getOutputSatoshisList(psbt).slice(1), outputSatoshis, 0);
            const states = fill<CAT721State, typeof TX_INPUT_COUNT_MAX>({ ownerAddr: '', localId: 0n }, TX_INPUT_COUNT_MAX);
            states[0] = token.state;
            contract.unlock(ownerAddrOrScripts, localIds, scriptIndexes, outputSatoshis, states, BigInt(curPsbt.txOutputs.length - 1));
            guardContract = contract;
            witnesses[1] = contract.methodCallToWitness();
        };
        psbt.updateCovenantInput(0, token, { invokeMethod: tokenInvoke });
        psbt.updateCovenantInput(1, guard, { invokeMethod: guardInvoke });
        const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(Psbt.fromHex(signed));
        tokenInvoke(tokenContract!, psbt);
        guardInvoke(guardContract!, psbt);
        for (let i = 0; i <= 1; i += 1) {
            psbt.finalizeInput(i, () => ({ finalScriptWitness: witnessStackToScriptWitness(witnesses[i]) }));
        }
        return psbt;
    }

    it('control: CAT20 with exact ancestry verifies and pins the output', async function () {
        this.timeout(120_000);
        const spend = await buildCat20Spend('none');
        expectAllInputsVerify(spend);
        expect(uint8ArrayToHex(spend.txOutputs[1].script)).to.equal(ft.tracedUtxos[0].token.lockingScriptHex);
        // output 1's state hash in the output-0 state root, expected from literals
        expect(spend.getTxoStateHashes()[0]).to.equal(CAT20.stateHash({ ownerAddr: tokenReceiverAddr, amount: 1000n }));
    });

    for (const drift of ['prevTxId', 'prevPrevInputScript', 'outputIndex'] as const) {
        it(`CAT20 rejects ${drift} on the VM`, async function () {
            this.timeout(120_000);
            expectInputRejectedByVm(await buildCat20Spend(drift), 0, 'SCRIPT_ERR_EQUALVERIFY');
        });
    }

    it('control: CAT721 with exact ancestry verifies and pins the output', async function () {
        this.timeout(120_000);
        const spend = await buildCat721Spend('none');
        expectAllInputsVerify(spend);
        expect(uint8ArrayToHex(spend.txOutputs[1].script)).to.equal(nft.tracedUtxos[0].nft.lockingScriptHex);
        expect(spend.getTxoStateHashes()[0]).to.equal(CAT721.stateHash({ ownerAddr: tokenReceiverAddr, localId: 0n }));
    });

    for (const drift of ['prevTxId', 'prevPrevInputScript', 'outputIndex'] as const) {
        it(`CAT721 rejects ${drift} on the VM`, async function () {
            this.timeout(120_000);
            expectInputRejectedByVm(await buildCat721Spend(drift), 0, 'SCRIPT_ERR_EQUALVERIFY');
        });
    }
});
