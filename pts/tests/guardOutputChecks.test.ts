import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import {
    CAT20,
    CAT20Covenant,
    CAT20Guard1TokenType,
    CAT20Guard2TokenTypes,
    CAT20GuardAlias,
    CAT20GuardConstState,
    CAT20GuardCovenant,
    CAT20State,
    CAT721,
    CAT721Covenant,
    CAT721Guard,
    CAT721GuardCovenant,
    CAT721StateLib,
    Postage,
    catToXOnly,
    getDummyUtxo,
    isP2TR,
    pubKeyPrefix,
    unlockCAT20Guard,
} from '@pearl/cat-sdk';
import {
    ExtPsbt,
    PubKey,
    STATE_OUTPUT_COUNT_MAX,
    TX_INPUT_COUNT_MAX,
    Witness,
    bvmVerify,
    fill,
    getBackTraceInfo,
    toByteString,
    uint8ArrayToHex,
} from '@scrypt-inc/scrypt-ts-btc';
import { psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import { loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { createFt, TestFt } from './utils/testFTGenerater';
import { createNft, TestNft } from './utils/testNFTGenerater';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';

const { witnessStackToScriptWitness } = psbtutils;

/**
 * Guard leaves only allow token outputs whose owner is a valid
 * owner encoding (P2WPKH / P2TR / 32-byte contract hash) and whose value is
 * non-zero; the CAT721 guard also bounds an output's script index below at -1.
 *
 * Each case is checked on both layers:
 * - simulation: finalizeAllInputs() re-runs the @method body;
 * - script VM: the signed witnesses are attached directly (no simulation) and
 *   bvmVerify must reject the guard input.
 * The control of each group builds the same transaction with valid values and
 * must pass both layers.
 */

type Built = { psbt: ExtPsbt; guardInputIndex: number; witnesses: Witness[] };

type OutputCase = {
    /** value of the single token output */
    outputSatoshis?: number;
    /** owner written into the token output's state */
    ownerAddr?: string;
    /** cat721 only: the script index presented for the output */
    nftScriptIndex?: bigint;
};

function expectBothLayersPass(built: Built): void {
    built.psbt.finalizeAllInputs();
    expect(built.psbt.isFinalized).to.equal(true);
    for (let i = 0; i <= built.guardInputIndex; i++) {
        expect(bvmVerify(built.psbt, i), `input ${i} should verify on the script VM`).to.equal(true);
    }
}

function expectSimulationRejects(built: Built): void {
    expect(() => built.psbt.finalizeAllInputs()).to.throw('Execution failed');
}

function expectVmRejectsGuard(built: Built): void {
    for (let i = 0; i <= built.guardInputIndex; i++) {
        built.psbt.finalizeInput(i, () => ({
            finalScriptWitness: witnessStackToScriptWitness(built.witnesses[i]),
        }));
    }
    const result = bvmVerify(built.psbt, built.guardInputIndex);
    expect(result, 'the script VM must reject the guard input').to.not.equal(true);
}

describe('guard token outputs carry a valid owner and a non-zero value', () => {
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

    for (const alias of ['guard1TokenType', 'guard2TokenTypes'] as CAT20GuardAlias[]) {
        describe(`CAT20 ${alias}`, () => {
            it('control: a 546-sat output to the input owner passes both layers', async () => {
                const ft = await createFt([1000n], mainAddress, 'g');
                expectBothLayersPass(await buildCat20GuardSpend(ft, alias, {}));
            });

            it('rejects a token output carrying zero value (simulation)', async () => {
                const ft = await createFt([1000n], mainAddress, 'g');
                expectSimulationRejects(await buildCat20GuardSpend(ft, alias, { outputSatoshis: 0 }));
            });

            it('rejects a token output carrying zero value (script VM)', async () => {
                const ft = await createFt([1000n], mainAddress, 'g');
                expectVmRejectsGuard(await buildCat20GuardSpend(ft, alias, { outputSatoshis: 0 }));
            });

            for (const bytes of [20, 33]) {
                it(`rejects a token output whose owner is ${bytes} bytes (simulation)`, async () => {
                    const ft = await createFt([1000n], mainAddress, 'g');
                    expectSimulationRejects(await buildCat20GuardSpend(ft, alias, { ownerAddr: '66'.repeat(bytes) }));
                });
            }

            it('rejects a token output whose owner is 20 bytes (script VM)', async () => {
                const ft = await createFt([1000n], mainAddress, 'g');
                expectVmRejectsGuard(await buildCat20GuardSpend(ft, alias, { ownerAddr: '66'.repeat(20) }));
            });
        });
    }

    describe('CAT721 guard', () => {
        it('control: a 546-sat output to the input owner passes both layers', async () => {
            const nft = await createNft('g', 1, mainAddress);
            expectBothLayersPass(await buildCat721GuardSpend(nft, {}));
        });

        it('rejects an nft output carrying zero value (simulation)', async () => {
            const nft = await createNft('g', 1, mainAddress);
            expectSimulationRejects(await buildCat721GuardSpend(nft, { outputSatoshis: 0 }));
        });

        it('rejects an nft output carrying zero value (script VM)', async () => {
            const nft = await createNft('g', 1, mainAddress);
            expectVmRejectsGuard(await buildCat721GuardSpend(nft, { outputSatoshis: 0 }));
        });

        for (const bytes of [20, 33]) {
            it(`rejects an nft output whose owner is ${bytes} bytes (simulation)`, async () => {
                const nft = await createNft('g', 1, mainAddress);
                expectSimulationRejects(await buildCat721GuardSpend(nft, { ownerAddr: '66'.repeat(bytes) }));
            });
        }

        it('rejects an nft output whose owner is 20 bytes (script VM)', async () => {
            const nft = await createNft('g', 1, mainAddress);
            expectVmRejectsGuard(await buildCat721GuardSpend(nft, { ownerAddr: '66'.repeat(20) }));
        });

        it('rejects an output script index of -2 (simulation)', async () => {
            const nft = await createNft('g', 1, mainAddress);
            expectSimulationRejects(await buildCat721GuardSpend(nft, { nftScriptIndex: -2n }));
        });

        it('rejects an output script index of -2 (script VM)', async () => {
            const nft = await createNft('g', 1, mainAddress);
            expectVmRejectsGuard(await buildCat721GuardSpend(nft, { nftScriptIndex: -2n }));
        });
    });

    function cat20GuardState(ft: TestFt, alias: CAT20GuardAlias): CAT20GuardConstState {
        const state = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        state.tokenScripts[0] = ft.tracedUtxos[0].token.lockingScriptHex;
        state.deployerAddr = ft.tracedUtxos[0].token.state.ownerAddr;
        if (alias === 'guard2TokenTypes') {
            ft.tracedUtxos.forEach((utxo, index) => {
                state.tokenScriptIndexes[index] = 0n;
                state.inputStateHashes[index] = CAT20.stateHash(utxo.token.state);
            });
            state.tokenAmounts[0] = ft.tracedUtxos.reduce((sum, utxo) => sum + utxo.token.state.amount, 0n);
        }
        return state;
    }

    async function fundGuard<T extends CAT20GuardCovenant | CAT721GuardCovenant>(guard: T): Promise<void> {
        const psbt = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(guard, 1e8);
        const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signedPsbtHex)).finalizeAllInputs();
    }

    async function buildCat20GuardSpend(ft: TestFt, alias: CAT20GuardAlias, c: OutputCase): Promise<Built> {
        const guardState = cat20GuardState(ft, alias);
        const guardCovenant = new CAT20GuardCovenant(guardState, undefined, alias);
        await fundGuard(guardCovenant);

        const guardInputIndex = ft.tracedUtxos.length;
        const psbt = new ExtPsbt();
        ft.tracedUtxos.forEach((utxo) => psbt.addCovenantInput(utxo.token));
        psbt.addCovenantInput(guardCovenant);

        const total = ft.tracedUtxos.reduce((sum, utxo) => sum + utxo.token.state.amount, 0n);
        const outputState: CAT20State = {
            ownerAddr: c.ownerAddr ?? ft.tracedUtxos[0].token.state.ownerAddr,
            amount: total,
        };
        const outputToken = new CAT20Covenant(ft.generater.deployInfo.minterAddr, outputState);
        psbt.addCovenantOutput(outputToken, c.outputSatoshis ?? Postage.TOKEN_POSTAGE);
        psbt.change(mainAddress, 0);

        const witnesses: Witness[] = [];
        const ftContracts: CAT20[] = [];
        let guardContract: CAT20Guard1TokenType | CAT20Guard2TokenTypes;

        const ftInvoke = (inputIndex: number) => (contract: CAT20, curPsbt: ExtPsbt) => {
            const utxo = ft.tracedUtxos[inputIndex];
            contract.unlock(
                {
                    userPubKeyPrefix: mainPubKey.prefix,
                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                    userSig: curPsbt.getSig(inputIndex, { address: mainAddress }),
                    contractInputIndexVal: -1n,
                },
                guardState,
                BigInt(guardInputIndex),
                getBackTraceInfo(utxo.trace.prevTxHex, utxo.trace.prevPrevTxHex, utxo.trace.prevTxInput),
            );
            ftContracts[inputIndex] = contract;
            witnesses[inputIndex] = contract.methodCallToWitness();
        };

        const guardInvoke = (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, curPsbt: ExtPsbt) => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(
                curPsbt.txOutputs.slice(1).map((output) => toByteString(uint8ArrayToHex(output.script))),
                ownerAddrOrScripts,
                0,
            );
            applyArray([outputState.ownerAddr], ownerAddrOrScripts, 0);
            const outputTokens = fill(0n, STATE_OUTPUT_COUNT_MAX);
            applyArray([outputState.amount], outputTokens, 0);
            const tokenScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([0n], tokenScriptIndexes, 0);
            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(getOutputSatoshisList(curPsbt).slice(1), outputSatoshis, 0);
            const ftStates = fill({ ownerAddr: toByteString(''), amount: 0n }, TX_INPUT_COUNT_MAX);
            applyArray(ft.tracedUtxos.map((utxo) => utxo.token.state), ftStates, 0);
            unlockCAT20Guard(
                contract,
                ownerAddrOrScripts,
                outputTokens,
                tokenScriptIndexes,
                outputSatoshis,
                ftStates,
                BigInt(curPsbt.txOutputs.length - 1),
                {
                    userPubKeyPrefix: mainPubKey.prefix,
                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                    userSig: curPsbt.getSig(guardInputIndex, { address: mainAddress }),
                    contractInputIndexVal: -1n,
                },
            );
            guardContract = contract;
            witnesses[guardInputIndex] = contract.methodCallToWitness();
        };

        ft.tracedUtxos.forEach((utxo, inputIndex) => {
            psbt.updateCovenantInput(inputIndex, utxo.token, { invokeMethod: ftInvoke(inputIndex) });
        });
        psbt.updateCovenantInput(guardInputIndex, guardCovenant, { invokeMethod: guardInvoke });

        const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signedPsbtHex));
        // re-invoke with the real signatures so the captured witnesses are complete
        ft.tracedUtxos.forEach((_utxo, inputIndex) => ftInvoke(inputIndex)(ftContracts[inputIndex], psbt));
        guardInvoke(guardContract!, psbt);
        return { psbt, guardInputIndex, witnesses };
    }

    async function buildCat721GuardSpend(nft: TestNft, c: OutputCase): Promise<Built> {
        const guardState = CAT721Guard.createEmptyState();
        guardState.nftScripts[0] = nft.tracedUtxos[0].nft.lockingScriptHex;
        nft.tracedUtxos.forEach((utxo, inputIndex) => {
            guardState.nftScriptIndexes[inputIndex] = 0n;
            guardState.inputStateHashes[inputIndex] = CAT721StateLib.stateHash(utxo.nft.state);
        });
        const guardCovenant = new CAT721GuardCovenant(guardState);
        await fundGuard(guardCovenant);

        const guardInputIndex = nft.tracedUtxos.length;
        const psbt = new ExtPsbt({ forceAddStateRootHashOutput: true });
        nft.tracedUtxos.forEach((utxo) => psbt.addCovenantInput(utxo.nft));
        psbt.addCovenantInput(guardCovenant);

        const outputState = {
            ownerAddr: c.ownerAddr ?? nft.tracedUtxos[0].nft.state.ownerAddr,
            localId: nft.tracedUtxos[0].nft.state.localId,
        };
        const outputNft = new CAT721Covenant(nft.generater.deployInfo.minterAddr, outputState);
        psbt.addCovenantOutput(outputNft, c.outputSatoshis ?? Postage.NFT_POSTAGE);

        const witnesses: Witness[] = [];
        const nftContracts: CAT721[] = [];
        let guardContract: CAT721Guard;

        const nftInvoke = (inputIndex: number) => (contract: CAT721, curPsbt: ExtPsbt) => {
            const utxo = nft.tracedUtxos[inputIndex];
            contract.unlock(
                {
                    userPubKeyPrefix: mainPubKey.prefix,
                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                    userSig: curPsbt.getSig(inputIndex, { address: mainAddress }),
                    contractInputIndexVal: -1n,
                },
                guardState,
                BigInt(guardInputIndex),
                getBackTraceInfo(utxo.trace.prevTxHex, utxo.trace.prevPrevTxHex, utxo.trace.prevTxInput),
            );
            nftContracts[inputIndex] = contract;
            witnesses[inputIndex] = contract.methodCallToWitness();
        };

        const guardInvoke = (contract: CAT721Guard, curPsbt: ExtPsbt) => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(
                curPsbt.txOutputs.slice(1).map((output) => toByteString(uint8ArrayToHex(output.script))),
                ownerAddrOrScripts,
                0,
            );
            applyArray([outputState.ownerAddr], ownerAddrOrScripts, 0);
            const outputLocalIds = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([outputState.localId], outputLocalIds, 0);
            const nftScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([c.nftScriptIndex ?? 0n], nftScriptIndexes, 0);
            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(getOutputSatoshisList(curPsbt).slice(1), outputSatoshis, 0);
            const nftStates = fill({ ownerAddr: toByteString(''), localId: 0n }, TX_INPUT_COUNT_MAX);
            applyArray(nft.tracedUtxos.map((utxo) => utxo.nft.state), nftStates, 0);
            contract.unlock(
                ownerAddrOrScripts,
                outputLocalIds,
                nftScriptIndexes,
                outputSatoshis,
                nftStates,
                BigInt(curPsbt.txOutputs.length - 1),
            );
            guardContract = contract;
            witnesses[guardInputIndex] = contract.methodCallToWitness();
        };

        nft.tracedUtxos.forEach((utxo, inputIndex) => {
            psbt.updateCovenantInput(inputIndex, utxo.nft, { invokeMethod: nftInvoke(inputIndex) });
        });
        psbt.updateCovenantInput(guardInputIndex, guardCovenant, { invokeMethod: guardInvoke });

        const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signedPsbtHex));
        nft.tracedUtxos.forEach((_utxo, inputIndex) => nftInvoke(inputIndex)(nftContracts[inputIndex], psbt));
        guardInvoke(guardContract!, psbt);
        return { psbt, guardInputIndex, witnesses };
    }
});
