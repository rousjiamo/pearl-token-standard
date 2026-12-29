import * as dotenv from 'dotenv';
dotenv.config();

import { expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';
use(chaiAsPromised);
import { loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import {
    CAT20,
    CAT20Covenant,
    CAT20GuardConstState,
    CAT20GuardCovenant,
    CAT20Guard1TokenType,
    CAT20Guard2TokenTypes,
    CAT20State,
    CAT20StateLib,
    Postage,
    catToXOnly,
    getDummyUtxo,
    isP2TR,
    pubKeyPrefix,
    satoshiToHex,
    toTokenAddress,
    unlockCAT20Guard,
} from '@pearl/cat-sdk';
import {
    PubKey,
    ExtPsbt,
    getBackTraceInfo,
    fill,
    toByteString,
    STATE_OUTPUT_COUNT_MAX,
    uint8ArrayToHex,
    TX_INPUT_COUNT_MAX,
    Witness,
    bvmVerify,
    Sig,
} from '@scrypt-inc/scrypt-ts-btc';
import { psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import { createFt, TestFt } from './utils/testFTGenerater';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';

const { witnessStackToScriptWitness } = psbtutils;

describe('guard size phase 1 regressions', () => {
    let mainAddress: string;
    let mainPubKey: { prefix: string; xOnlyPubKey: PubKey };

    before(async () => {
        loadAllArtifacts();
        mainAddress = await testSigner.getAddress();
        mainPubKey = {
            prefix: isP2TR(mainAddress) ? '' : pubKeyPrefix(await testSigner.getPublicKey()),
            xOnlyPubKey: PubKey(catToXOnly(await testSigner.getPublicKey(), isP2TR(mainAddress))),
        };
    });

    function guardState(ft: TestFt): CAT20GuardConstState {
        const state = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        state.tokenScripts[0] = ft.tracedUtxos[0].token.lockingScriptHex;
        state.deployerAddr = toTokenAddress(mainAddress);
        return state;
    }

    function clone(state: CAT20GuardConstState): CAT20GuardConstState {
        return {
            tokenScripts: [...state.tokenScripts] as typeof state.tokenScripts,
            tokenAmounts: [...state.tokenAmounts] as typeof state.tokenAmounts,
            tokenBurnAmounts: [...state.tokenBurnAmounts] as typeof state.tokenBurnAmounts,
            inputStateHashes: [...state.inputStateHashes] as typeof state.inputStateHashes,
            tokenScriptIndexes: [...state.tokenScriptIndexes] as typeof state.tokenScriptIndexes,
            deployerAddr: state.deployerAddr,
        };
    }

    it('control: the merged guard loop accepts a correct spend on the script VM', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        const state = guardState(ft);
        const { psbt, guardInputIndex } = await buildSpend(ft, state, state);
        for (let i = 0; i <= guardInputIndex; i++) expect(bvmVerify(psbt, i)).to.equal(true);
    });

    it('1: rejects a token input whose state hash is wrong', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        const state = guardState(ft);
        const { psbt, guardInputIndex } = await buildSpend(ft, state, state, (states) => {
            states[0]!.ownerAddr = 'aa'.repeat(32);
        });
        expect(bvmVerify(psbt, guardInputIndex)).to.not.equal(true);
    });

    it('2: rejects when CAT20 sees a different guard state hash', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        const onChain = guardState(ft);
        const claimed = clone(onChain);
        claimed.deployerAddr = 'aa'.repeat(20);
        const { psbt } = await buildSpend(ft, onChain, claimed);
        expect(bvmVerify(psbt, 0)).to.not.equal(true);
    });

    it('3: rejects a fake token state at the guard own non-token input', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        const state = guardState(ft);
        const { psbt, guardInputIndex } = await buildSpend(ft, state, state, (states) => {
            states[ft.tracedUtxos.length] = { ownerAddr: toTokenAddress(mainAddress), amount: 250n };
        }, 1250n);
        expect(bvmVerify(psbt, guardInputIndex)).to.not.equal(true);
    });

    it('4: rejects a malformed guard2 state hash slot on the guard path', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        const state = guardState(ft);
        state.tokenAmounts[0] = 1000n;
        state.tokenScriptIndexes[0] = 0n;
        state.inputStateHashes[0] = CAT20StateLib.stateHash(ft.tracedUtxos[0].token.state);
        state.inputStateHashes[2] = 'aa';
        const { psbt, guardInputIndex } = await buildSpend(ft, state, state, undefined, 1000n, 'guard2TokenTypes');
        expect(bvmVerify(psbt, guardInputIndex)).to.not.equal(true);
    });

    it('5: rejects guard state whose token script is the guard own script', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        const state = guardState(ft);
        state.tokenScripts[0] = new CAT20GuardCovenant(state).lockingScriptHex;
        const { psbt, guardInputIndex } = await buildSpend(ft, state, state);
        expect(bvmVerify(psbt, guardInputIndex)).to.not.equal(true);
    });

    it('5a: the self-overlap assert is what rejects the otherwise valid loop', () => {
        const state = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        state.deployerAddr = toTokenAddress(mainAddress);
        const guardScript = new CAT20GuardCovenant().lockingScriptHex;
        state.tokenScripts[0] = guardScript;
        const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
        ownerAddrOrScripts[0] = guardScript;
        const outputTokens = fill(0n, STATE_OUTPUT_COUNT_MAX);
        outputTokens[0] = 1000n;
        const tokenScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
        tokenScriptIndexes[0] = 0n;
        const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
        outputSatoshis[0] = satoshiToHex(546n);
        const ftStates = fill({ ownerAddr: toByteString(''), amount: 0n }, TX_INPUT_COUNT_MAX);
        ftStates[0] = { ownerAddr: toTokenAddress(mainAddress), amount: 1000n };
        const guard = new CAT20Guard1TokenType();
        Object.assign(guard, {
            state,
            checkInputStateHash: () => undefined,
            isPubFunction: () => false,
            checkSig: () => true,
            buildStateOutputs: () => '',
            checkOutputs: () => true,
        });
        guard.spentFromInput({
            isFinalizing: true,
            setSighashType: () => undefined,
            getInputCtx: () => ({
                shPreimage: {},
                inputIndexVal: 0n,
                inputCount: 1n,
                prevouts: [],
                prevout: {},
                spentScripts: [guardScript, '', '', '', '', ''],
                spentAmounts: [],
                inputStateProofs: [],
                inputStateProof: {},
                nextStateHashes: [CAT20StateLib.stateHash({ ownerAddr: guardScript, amount: 1000n }), '', '', '', ''],
            }),
        } as never, 0);
        expect(() => guard.unlock(
            ownerAddrOrScripts,
            outputTokens,
            tokenScriptIndexes,
            outputSatoshis,
            ftStates,
            1n,
            {
                userPubKeyPrefix: mainPubKey.prefix,
                userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                userSig: '00'.repeat(64) as Sig,
                contractInputIndexVal: -1n,
            },
        )).to.throw();
    });

    it('6: rejects spending token A with token B guard', () => {
        const scriptA = `5120${'11'.repeat(32)}`;
        const scriptB = `5120${'22'.repeat(32)}`;
        const guardScript = `5120${'33'.repeat(32)}`;
        const ft = new CAT20(scriptA, guardScript);
        const state = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        state.tokenScripts[0] = scriptB;
        Object.assign(ft, {
            state: { ownerAddr: toTokenAddress(mainAddress), amount: 1n },
            backtraceToScript: () => true,
            checkInputStateHash: () => undefined,
            isPubFunction: () => false,
            checkSig: () => true,
        });
        ft.spentFromInput({
            isFinalizing: true,
            setSighashType: () => undefined,
            getInputCtx: () => ({
                shPreimage: {},
                inputIndexVal: 0n,
                inputCount: 2n,
                prevouts: [],
                prevout: {},
                spentScripts: [scriptA, guardScript, '', '', '', ''],
                spentAmounts: [],
                inputStateProofs: [],
                inputStateProof: {},
                nextStateHashes: ['', '', '', '', ''],
            }),
        } as never, 0);
        expect(() => ft.unlock({
            userPubKeyPrefix: mainPubKey.prefix,
            userXOnlyPubKey: mainPubKey.xOnlyPubKey,
            userSig: '00'.repeat(64) as Sig,
            contractInputIndexVal: -1n,
        }, state, 1n, {} as never)).to.throw();
    });

    async function buildSpend(
        ft: TestFt,
        onChainState: CAT20GuardConstState,
        claimedState: CAT20GuardConstState,
        mutateFtStates?: (states: CAT20State[]) => void,
        outputAmount = 1000n,
        guardAlias?: 'guard1TokenType' | 'guard2TokenTypes',
    ): Promise<{ psbt: ExtPsbt; guardInputIndex: number; witnesses: Witness[] }> {
        const guardCovenant = new CAT20GuardCovenant(onChainState, undefined, guardAlias);
        {
            const psbt = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(guardCovenant, 1e8);
            const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
            psbt.combine(ExtPsbt.fromHex(signedPsbtHex)).finalizeAllInputs();
        }

        const guardInputIndex = ft.tracedUtxos.length;
        const psbt = new ExtPsbt();
        ft.tracedUtxos.forEach((utxo) => psbt.addCovenantInput(utxo.token));
        psbt.addCovenantInput(guardCovenant);
        const outputState: CAT20State = { ownerAddr: ft.tracedUtxos[0].token.state.ownerAddr, amount: outputAmount };
        const outputToken = new CAT20Covenant(ft.generater.deployInfo.minterAddr, outputState);
        psbt.addCovenantOutput(outputToken, Postage.TOKEN_POSTAGE);
        psbt.change(mainAddress, 0);

        const witnesses: Witness[] = [];
        const ftContracts: CAT20[] = [];
        let guardContract: CAT20Guard1TokenType | CAT20Guard2TokenTypes;
        const ftInvoke = (inputIndex: number) => (contract: CAT20, curPsbt: ExtPsbt) => {
            contract.unlock({
                userPubKeyPrefix: mainPubKey.prefix,
                userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                userSig: curPsbt.getSig(inputIndex, { address: mainAddress }),
                contractInputIndexVal: -1n,
            }, claimedState, BigInt(guardInputIndex), getBackTraceInfo(
                ft.tracedUtxos[inputIndex].trace.prevTxHex,
                ft.tracedUtxos[inputIndex].trace.prevPrevTxHex,
                ft.tracedUtxos[inputIndex].trace.prevTxInput,
            ));
            ftContracts[inputIndex] = contract;
            witnesses[inputIndex] = contract.methodCallToWitness();
        };
        const guardInvoke = (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, curPsbt: ExtPsbt) => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            const outputScripts = curPsbt.txOutputs.slice(1).map((output) => toByteString(uint8ArrayToHex(output.script)));
            applyArray(outputScripts, ownerAddrOrScripts, 0);
            applyArray([outputToken.state.ownerAddr], ownerAddrOrScripts, 0);
            const outputTokens = fill(0n, STATE_OUTPUT_COUNT_MAX);
            applyArray([outputToken.state.amount], outputTokens, 0);
            const tokenScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([0n], tokenScriptIndexes, 0);
            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(getOutputSatoshisList(psbt).slice(1), outputSatoshis, 0);
            const ftStates = fill({ ownerAddr: toByteString(''), amount: 0n }, TX_INPUT_COUNT_MAX);
            const inputFtStates = ft.tracedUtxos.map((utxo) => ({ ...utxo.token.state }));
            applyArray(inputFtStates, ftStates, 0);
            mutateFtStates?.(ftStates);
            const outputCount = curPsbt.txOutputs.length - 1;
            unlockCAT20Guard(contract, ownerAddrOrScripts, outputTokens, tokenScriptIndexes, outputSatoshis, ftStates, BigInt(outputCount), {
                userPubKeyPrefix: mainPubKey.prefix,
                userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                userSig: curPsbt.getSig(guardInputIndex, { address: mainAddress }),
                contractInputIndexVal: -1n,
            });
            guardContract = contract;
            witnesses[guardInputIndex] = contract.methodCallToWitness();
        };

        ft.tracedUtxos.forEach((utxo, inputIndex) => {
            psbt.updateCovenantInput(inputIndex, utxo.token, { invokeMethod: ftInvoke(inputIndex) });
        });
        psbt.updateCovenantInput(guardInputIndex, guardCovenant, { invokeMethod: guardInvoke });
        const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signedPsbtHex));
        ft.tracedUtxos.forEach((_utxo, inputIndex) => ftInvoke(inputIndex)(ftContracts[inputIndex], psbt));
        guardInvoke(guardContract!, psbt);
        for (let i = 0; i <= guardInputIndex; i++) {
            psbt.finalizeInput(i, () => ({
                finalScriptWitness: witnessStackToScriptWitness(witnesses[i]),
            }));
        }
        return { psbt, guardInputIndex, witnesses };
    }
});
