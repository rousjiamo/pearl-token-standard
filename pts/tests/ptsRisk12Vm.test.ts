import * as dotenv from 'dotenv';
dotenv.config();

import { expect, use } from 'chai';
import { CAT20Guard1TokenType, CAT20Guard2TokenTypes } from '@pearl/cat-sdk';
import { loadAllArtifacts } from './features/cat20/utils';
import chaiAsPromised from 'chai-as-promised';
import { testSigner } from './utils/testSigner';
import {
    catToXOnly,
    getDummyUtxo,
    isP2TR,
    pubKeyPrefix,
    toTokenAddress,
    CAT20Covenant,
    CAT20,
    CAT20State,
    CAT20StateLib,
    Postage,
    CAT20GuardCovenant,
    unlockCAT20Guard,
} from '@pearl/cat-sdk';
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

    it('P1: a malformed guard record is rejected on both guard leaves', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        return expect(
            testCase(ft, [1000n], [], {
                guardState: (state) => {
                    state.inputStateHashes[0] = CAT20StateLib.stateHash(ft.tracedUtxos[0].token.state);
                },
            }),
        ).to.eventually.be.rejected;
    });

    it('P2: a guard record beyond the real token inputs is rejected', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        return expect(
            testCase(ft, [1000n], [], {
                guardState: (state) => {
                    state.inputStateHashes[1] = CAT20StateLib.stateHash(ft.tracedUtxos[0].token.state);
                    state.tokenScriptIndexes[1] = 0n;
                    state.tokenAmounts[0] = 1000n;
                },
                ftStates: (states) => {
                    states[1] = ft.tracedUtxos[0].token.state;
                },
            }),
        ).to.eventually.be.rejected;
    });

    it('P2: a fake token UTXO without minter history is rejected', async () => {
        const ft = await createFt([1000n], mainAddress, 'test');
        const fake = new CAT20Covenant(ft.generater.deployInfo.minterAddr, {
            ownerAddr: ft.tracedUtxos[0].token.state.ownerAddr,
            amount: 1000n,
        });
        {
            const psbt = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(fake, 1e8);
            const signedPsbtHex = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
            psbt.combine(ExtPsbt.fromHex(signedPsbtHex)).finalizeAllInputs();
        }
        ft.tracedUtxos.push({ token: fake, trace: undefined as never });
        return expect(
            testCase(ft, [2000n], [], {
                guardState: (state) => {
                    state.inputStateHashes[1] = CAT20StateLib.stateHash(fake.state);
                    state.tokenScriptIndexes[1] = 0n;
                    state.tokenAmounts[0] = 2000n;
                },
            }),
        ).to.eventually.be.rejected;
    });

    type CaseOptions = {
        guardState?: (state: ReturnType<typeof CAT20GuardCovenant.createEmptyState>) => void;
        ftStates?: (states: CAT20State[]) => void;
    };

    async function testCase(
        ft: TestFt,
        outputAmountList: bigint[],
        burnAmountList: bigint[],
        options: CaseOptions = {},
    ) {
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
        options.guardState?.(guardState);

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
        const psbt = new ExtPsbt({ forceAddStateRootHashOutput: true });
        ft.tracedUtxos.forEach((utxo) => {
            psbt.addCovenantInput(utxo.token);
        });
        psbt.addCovenantInput(guardCovenant);
        outputStates.forEach((state) => {
            psbt.addCovenantOutput(new CAT20Covenant(ft.generater.deployInfo.minterAddr, state), Postage.TOKEN_POSTAGE);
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
                options.ftStates?.(ftStates);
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
