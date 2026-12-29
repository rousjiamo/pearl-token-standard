import * as dotenv from 'dotenv';
dotenv.config();

import { expect, use } from 'chai';
import { CAT20Guard1TokenType, CAT20Guard2TokenTypes } from '@pearl/cat-sdk';
import { loadAllArtifacts } from './features/cat20/utils';
import chaiAsPromised from 'chai-as-promised';
import { testSigner } from './utils/testSigner';
import { catToXOnly, getDummyUtxo, isP2TR, pubKeyPrefix, toTokenAddress, CAT20Covenant, CAT20,  CAT20State, CAT20StateLib, Postage,
    CAT20GuardCovenant, unlockCAT20Guard} from '@pearl/cat-sdk';
import {
    PubKey,
    ExtPsbt,
    bvmVerify,
    getBackTraceInfo,
    fill,
    toByteString,
    STATE_OUTPUT_COUNT_MAX,
    uint8ArrayToHex,
    TX_INPUT_COUNT_MAX,
} from '@scrypt-inc/scrypt-ts-btc';
import { createFt, TestFt } from './utils/testFTGenerater';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';

use(chaiAsPromised);

describe('Test incorrect amount for ft', () => {
    let mainAddress: string;
    let mainPubKey: {
        prefix: string;
        xOnlyPubKey: PubKey;
    };

    before(async () => {
        loadAllArtifacts();
        mainAddress = await testSigner.getAddress();
        mainPubKey = {
            prefix: isP2TR(mainAddress) ? '' : pubKeyPrefix(await testSigner.getPublicKey()),
            xOnlyPubKey: PubKey(catToXOnly(await testSigner.getPublicKey(), isP2TR(mainAddress))),
        };
    });

    it('should transfer, burn, and both when input amount is equal to output amount successfully', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        await testCase(ft, [1000n], [0n]);
        await testCase(ft, [], [1000n])
        await testCase(ft, [500n], [500n]);
    });

    describe('When output amount is less than the input amount', async () => {
        it('should fail on transfer: input=1000, output=999, burn=0', async () => {
            const ft = await createFt([1000n], mainAddress, 'test');
            return expect(testCase(ft, [999n], [])).to.eventually.be.rejectedWith(
                'Failed to finalize input 1: Execution failed, Error: Execution failed',
            );
        });
        it('should fail on burn: input=1000, output=0, burn=999', async () => {
            const ft = await createFt([1000n], mainAddress, 'test');
            return expect(testCase(ft, [], [999n])).to.eventually.be.rejectedWith(
                'Failed to finalize input 1: Execution failed, Error: Execution failed',
            );
        });
        it('should fail on both transfer and burn: input=1000, output=500, burn=499', async () => {
            const ft = await createFt([1000n], mainAddress, 'test');
            return expect(testCase(ft, [500n], [499n])).to.eventually.be.rejectedWith(
                'Failed to finalize input 1: Execution failed, Error: Execution failed',
            );
        });
    });

    describe('When output amount is greater than the input amount', async () => {
        it('should fail on transfer: input=1000, output=1001, burn=0', async () => {
            const ft = await createFt([1000n], mainAddress, 'test');
            return expect(testCase(ft, [1001n], [])).to.eventually.be.rejectedWith(
                'Failed to finalize input 1: Execution failed, Error: Execution failed',
            );
        });
        it('should fail on burn: input=1000, output=0, burn=1001', async () => {
            const ft = await createFt([1000n], mainAddress, 'test');
            return expect(testCase(ft, [], [1001n])).to.eventually.be.rejectedWith(
                'Failed to finalize input 1: Execution failed, Error: Execution failed',
            );
        });
        it('should fail on both transfer and burn: input=1000, output=500, burn=501', async () => {
            const ft = await createFt([1000n], mainAddress, 'test');
            return expect(testCase(ft, [500n], [501n])).to.eventually.be.rejectedWith(
                'Failed to finalize input 1: Execution failed, Error: Execution failed',
            );
        });
    });

    async function testCase(ft: TestFt, outputAmountList: bigint[], burnAmountList: bigint[]) {
        const guardState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));

        // only 1 type token
        guardState.tokenScripts[0] = ft.tracedUtxos[0].token.lockingScriptHex;
        guardState.tokenBurnAmounts[0] = burnAmountList.reduce((acc, amount) => acc + amount, 0n);
        // guard1 and guard2 both require the deployer's authorization
        guardState.deployerAddr = toTokenAddress(mainAddress);
        if (guardState.tokenBurnAmounts[0] !== 0n) {
            guardState.tokenAmounts[0] = ft.tracedUtxos.reduce((acc, utxo) => acc + utxo.token.state.amount, 0n);
            ft.tracedUtxos.forEach((utxo, i) => {
                guardState.inputStateHashes[i] = CAT20StateLib.stateHash(utxo.token.state);
                guardState.tokenScriptIndexes[i] = 0n;
            });
        }

        const outputStates: CAT20State[] = outputAmountList
            .filter((amount) => amount > 0n)
            .map((amount) => ({
                ownerAddr: ft.tracedUtxos[0].token.state.ownerAddr,
                amount,
            }));

        const guardCovenant = new CAT20GuardCovenant(guardState);
        {
            const psbt = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(guardCovenant, 1e8);
            const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
            psbt.combine(ExtPsbt.fromHex(signedPsbtHex)).finalizeAllInputs();
        }

        const guardInputIndex = ft.tracedUtxos.length;
        const psbt = new ExtPsbt({forceAddStateRootHashOutput: true});
        ft.tracedUtxos.forEach((utxo) => {
            psbt.addCovenantInput(utxo.token);
        });
        psbt.addCovenantInput(guardCovenant);
        outputStates.forEach((state) => {
            psbt.addCovenantOutput(
                new CAT20Covenant(ft.generater.deployInfo.minterAddr, state),
                Postage.TOKEN_POSTAGE,
            );
        });
        psbt.change(mainAddress, 0);

        const outputHasFt = outputStates.length > 0;

        ft.tracedUtxos.forEach((utxo, inputIndex) => {
            psbt.updateCovenantInput(inputIndex, utxo.token, {
                invokeMethod: (contract: CAT20, curPsbt: ExtPsbt) => {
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
                },
            });
        });
        psbt.updateCovenantInput(guardInputIndex, guardCovenant, {
            invokeMethod: (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, curPsbt: ExtPsbt) => {
                const ftOutputStartIndex = 1;
                const ftInputStartIndex = 0;
                const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
                {
                    // exclude the state hash root output
                    const outputScripts = curPsbt.txOutputs
                        .slice(1)
                        .map((output) => toByteString(uint8ArrayToHex(output.script)));
                    applyArray(outputScripts, ownerAddrOrScripts, ftOutputStartIndex - 1);
                    const ftOwnerAddrs = outputStates.map((state) => state.ownerAddr);
                    applyArray(ftOwnerAddrs, ownerAddrOrScripts, ftOutputStartIndex - 1);
                }

                const outputTokens = fill(0n, STATE_OUTPUT_COUNT_MAX);
                {
                    const ftOutputAmounts = outputStates.map((state) => state.amount);
                    if (outputHasFt) {
                        applyArray(ftOutputAmounts, outputTokens, ftOutputStartIndex - 1);
                    }
                }

                const tokenScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
                {
                    const ftScriptOutputIndexes = outputStates.map(() => 0n);
                    if (outputHasFt) {
                        applyArray(ftScriptOutputIndexes, tokenScriptIndexes, ftOutputStartIndex - 1);
                    }
                }

                const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
                {
                    applyArray(getOutputSatoshisList(psbt).slice(1), outputSatoshis, 0);
                }
                const ftStates = fill({ ownerAddr: toByteString(''), amount: 0n }, TX_INPUT_COUNT_MAX);
                {
                    const inputFtStates = ft.tracedUtxos.map((utxo) => utxo.token.state);
                    applyArray(inputFtStates, ftStates, ftInputStartIndex);
                }
                // const outputCount = outputHasFt ? curPsbt.txOutputs.length - 1 : curPsbt.txOutputs.length;
                const outputCount = curPsbt.txOutputs.length - 1; // exclude the state hash root output
                unlockCAT20Guard(
                    contract,
                    ownerAddrOrScripts,
                    outputTokens,
                    tokenScriptIndexes,
                    outputSatoshis,
                    ftStates,
                    BigInt(outputCount),
                    {
                        userPubKeyPrefix: mainPubKey.prefix,
                        userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                        userSig: curPsbt.getSig(guardInputIndex, { address: mainAddress }),
                        contractInputIndexVal: -1n,
                    },
                );
            },
        });
        const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signedPsbtHex)).finalizeAllInputs();
        expect(psbt.isFinalized).to.be.true;

        // Success cases: every input verifies on the script VM, and
        // every expected token output 1..n carries its covenant script and
        // state hash exactly.
        for (let i = 0; i <= guardInputIndex; i++) {
            expect(bvmVerify(psbt, i), `input ${i}`).to.be.true;
        }
        outputStates.forEach((state, i) => {
            const expected = new CAT20Covenant(ft.generater.deployInfo.minterAddr, state);
            const outputIndex = i + 1;
            expect(Buffer.from(psbt.txOutputs[outputIndex].script).toString('hex')).to.eq(expected.lockingScriptHex);
            expect(psbt.getTxoStateHashes()[outputIndex - 1]).to.eq(expected.stateHash);
        });
    }
});
