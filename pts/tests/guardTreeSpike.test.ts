import { expect, use } from 'chai';
import { CAT20Guard1TokenType, CAT20Guard2TokenTypes } from '@pearl/cat-sdk';
import { Sig } from '@scrypt-inc/scrypt-ts-btc';
import chaiAsPromised from 'chai-as-promised';
import {
    bvmVerify,
    ExtPsbt,
    fill,
    getBackTraceInfo,
    int32ToByteString,
    PubKey,
    STATE_OUTPUT_COUNT_MAX,
    toByteString,
    TX_INPUT_COUNT_MAX,
    Witness,
} from '@scrypt-inc/scrypt-ts-btc';
import {
    catToXOnly,
    ContractUnlockArgs,
    CAT20,
    CAT20Covenant,
    CAT20GuardAlias,
    CAT20GuardConstState,
    CAT20GuardCovenant,
    CAT20GuardStateLib,
    CAT20State,
    CAT20StateLib,
    getDummyUtxo,
    isP2TR,
    Postage,
    pubKeyPrefix,
    toTokenAddress,
    TracedCAT20Token,
    unlockCAT20Guard,
} from '@pearl/cat-sdk';
import { createFt, TestFt } from './utils/testFTGenerater';
import { testSigner } from './utils/testSigner';
import { loadAllArtifacts } from './features/cat20/utils';
import { getOutputSatoshisList } from './utils/txHelper';
import { psbtutils } from '@scrypt-inc/bitcoinjs-lib';

const { witnessStackToScriptWitness } = psbtutils;

use(chaiAsPromised);

type SpendOptions = {
    alias?: CAT20GuardAlias;
    burnAmounts?: bigint[];
    outputAmounts?: bigint[];
    outputIndexOverrides?: Array<bigint | undefined>;
    mutateOutputs?: (psbt: ExtPsbt) => void;
    wrongGuardBacktrace?: boolean;
    nonTokenOutputCollision?: boolean;
    mutateGuardState?: (state: CAT20GuardConstState) => void;
    claimedGuardStates?: CAT20GuardConstState[];
    guardInputIndexes?: number[];
    mutateFtStates?: (states: CAT20State[]) => void;
    inputStateOverrides?: Array<CAT20State | undefined>;
    afterGuardConstruction?: (state: CAT20GuardConstState) => void;
    afterGuardSeal?: (guard: CAT20GuardCovenant) => void;
    deployerArgs?: (guardInputIndex: number, currentPsbt: ExtPsbt) => ContractUnlockArgs;
    additionalGuard?: CAT20GuardCovenant;
    // C8: skip finalizeAllInputs (the TS simulation) and instead re-run each
    // unlock after signing, capture the materialized witnesses and attach them
    // directly — the attacker-built transaction, for script-VM negative tests
    captureRawWitnesses?: boolean;
};

type SpendResult = {
    psbt: ExtPsbt;
    guard: CAT20GuardCovenant;
    guardInputIndex: number;
    psbtLeaf: { script: Buffer; controlBlock: Buffer };
    rawWitnesses?: Buffer[][];
    // The token outputs the spend was built to produce (undefined slot
    // = that token type was fully burned)
    outputTokens: Array<CAT20Covenant | undefined>;
};

describe('CAT20Guard 1/2 compile and spend spike (post C-shrink)', () => {
    let address: string;
    let pubKeyPrefixValue: string;
    let xOnlyPubKey: PubKey;
    let tokenTypes: TestFt[];
    let collisionTokens: TestFt[];
    let singleToken: TestFt;

    before(async () => {
        loadAllArtifacts();
        address = await testSigner.getAddress();
        const publicKey = await testSigner.getPublicKey();
        const p2tr = isP2TR(address);
        pubKeyPrefixValue = p2tr ? '' : pubKeyPrefix(publicKey);
        xOnlyPubKey = PubKey(catToXOnly(publicKey, p2tr));
        tokenTypes = [];
        for (const [index, amount] of [11n, 22n, 33n, 44n].entries()) {
            tokenTypes.push(await createFt([amount], address, `guard-tree-${index}`));
        }
        collisionTokens = [
            await createFt([1n], address, 'collision-1'),
            await createFt([2n], address, 'collision-2'),
        ];
        singleToken = await createFt([1n], address, 'collision-single');
    });

    async function buildSpend(tracedInputs: TracedCAT20Token[], options: SpendOptions = {}): Promise<SpendResult> {
        const uniqueInputs = tracedInputs.filter(
            (input, index) =>
                tracedInputs.findIndex((candidate) => candidate.token.lockingScriptHex === input.token.lockingScriptHex) ===
                index,
        );
        const guardState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        guardState.deployerAddr = toTokenAddress(address);
        const intendedAlias: CAT20GuardAlias =
            options.alias ||
            (uniqueInputs.length === 1 && !options.burnAmounts?.some((amount) => amount > 0n)
                ? 'guard1TokenType'
                : 'guard2TokenTypes');
        const inputAmounts = uniqueInputs.map((input) =>
            tracedInputs
                .filter((candidate) => candidate.token.lockingScriptHex === input.token.lockingScriptHex)
                .reduce((sum, candidate) => sum + candidate.token.state.amount, 0n),
        );
        uniqueInputs.forEach((input, typeIndex) => {
            if (typeIndex === 0 || intendedAlias === 'guard2TokenTypes') {
                guardState.tokenScripts[typeIndex] = input.token.lockingScriptHex;
            }
            guardState.tokenBurnAmounts[typeIndex] = options.burnAmounts?.[typeIndex] || 0n;
            if (intendedAlias === 'guard2TokenTypes') {
                guardState.tokenAmounts[typeIndex] = inputAmounts[typeIndex];
            }
        });
        if (intendedAlias === 'guard2TokenTypes') {
            tracedInputs.forEach((input, inputIndex) => {
                const typeIndex = uniqueInputs.findIndex(
                    (candidate) => candidate.token.lockingScriptHex === input.token.lockingScriptHex,
                );
                const transactionInputIndex = inputIndex + (options.wrongGuardBacktrace ? 1 : 0);
                guardState.tokenScriptIndexes[transactionInputIndex] = BigInt(typeIndex);
                guardState.inputStateHashes[transactionInputIndex] = CAT20StateLib.stateHash(input.token.state);
            });
        }
        options.mutateGuardState?.(guardState);

        const guard = new CAT20GuardCovenant(guardState, undefined, options.alias);
        options.afterGuardConstruction?.(guardState);
        const guardFunding = new ExtPsbt()
            .spendUTXO(getDummyUtxo(address))
            .addCovenantOutput(guard, 1e8)
            .seal();
        const signedGuardFunding = await testSigner.signPsbt(guardFunding.toHex(), guardFunding.psbtOptions());
        guardFunding.combine(ExtPsbt.fromHex(signedGuardFunding)).finalizeAllInputs();
        options.afterGuardSeal?.(guard);
        if (options.wrongGuardBacktrace) {
            const wrongState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
            wrongState.tokenScripts[0] = guardState.tokenScripts[0];
            wrongState.tokenAmounts[0] = guardState.tokenAmounts[0] + 1n;
            wrongState.tokenScriptIndexes[0] = 0n;
            wrongState.inputStateHashes[0] = guardState.inputStateHashes[0];
            const wrongGuard = new CAT20GuardCovenant(wrongState, undefined, options.alias);
            const wrongFunding = new ExtPsbt()
                .spendUTXO(getDummyUtxo(address))
                .addCovenantOutput(wrongGuard, 1e8)
                .seal();
            const signedWrongFunding = await testSigner.signPsbt(wrongFunding.toHex(), wrongFunding.psbtOptions());
            wrongFunding.combine(ExtPsbt.fromHex(signedWrongFunding)).finalizeAllInputs();
            guard.bindToUtxo(wrongFunding.getStatefulCovenantUtxo(1));
        }
        if (options.additionalGuard) {
            const additionalFunding = new ExtPsbt()
                .spendUTXO(getDummyUtxo(address))
                .addCovenantOutput(options.additionalGuard, 1e8)
                .seal();
            const signedAdditionalFunding = await testSigner.signPsbt(
                additionalFunding.toHex(),
                additionalFunding.psbtOptions(),
            );
            additionalFunding.combine(ExtPsbt.fromHex(signedAdditionalFunding)).finalizeAllInputs();
        }

        const outputAmounts = uniqueInputs.map((input, typeIndex) =>
            options.outputAmounts?.[typeIndex] === undefined
                ? inputAmounts[typeIndex] - (options.burnAmounts?.[typeIndex] || 0n)
                : options.outputAmounts[typeIndex],
        );
        const outputTokens = uniqueInputs.map((input, typeIndex) =>
            outputAmounts[typeIndex] > 0n
                ? new CAT20Covenant(input.token.minterAddr, {
                      ownerAddr: input.token.state.ownerAddr,
                      amount: outputAmounts[typeIndex],
                  })
                : undefined,
        );

        const psbt = new ExtPsbt();
        outputTokens.forEach((output) => {
            if (output) {
                psbt.addCovenantOutput(output, Postage.TOKEN_POSTAGE);
            }
        });
        if (options.nonTokenOutputCollision) {
            psbt.addOutput({
                script: Buffer.from(uniqueInputs[0].token.lockingScriptHex, 'hex'),
                value: BigInt(Postage.TOKEN_POSTAGE),
            });
        }
        const inputTokens = tracedInputs.map((input, index) => {
            const override = options.inputStateOverrides?.[index];
            return override
                ? new CAT20Covenant(input.token.minterAddr, override).bindToUtxo(input.token.utxo!)
                : input.token;
        });
        const guardInputIndex = options.wrongGuardBacktrace ? 0 : tracedInputs.length;
        if (options.wrongGuardBacktrace) {
            psbt.addCovenantInput(guard, guard.selectedAlias);
        }
        inputTokens.forEach((input) => psbt.addCovenantInput(input));
        if (!options.wrongGuardBacktrace) {
            psbt.addCovenantInput(guard, guard.selectedAlias);
        }
        if (options.additionalGuard) {
            psbt.addCovenantInput(options.additionalGuard, options.additionalGuard.selectedAlias);
        }

        // C8: keep every unlock closure around with the contract instance the
        // decorator hands it, so captureRawWitnesses mode can re-run them on
        // the signed psbt and grab the materialized witnesses
        const invokedContracts: Array<CAT20 | CAT20Guard1TokenType | CAT20Guard2TokenTypes> = [];
        const rawWitnesses: any[] = [];
        const captureOrder: number[] = [];
        const ftInvokes: Array<(contract: CAT20, currentPsbt: ExtPsbt) => void> = [];
        inputTokens.forEach((input, inputIndex) => {
            const transactionInputIndex = inputIndex + (options.wrongGuardBacktrace ? 1 : 0);
            const invokeFtUnlock = (contract: CAT20, currentPsbt: ExtPsbt) => {
                const trace = tracedInputs[inputIndex].trace;
                invokedContracts[transactionInputIndex] = contract;
                contract.unlock(
                    {
                        userPubKeyPrefix: pubKeyPrefixValue,
                        userXOnlyPubKey: xOnlyPubKey,
                        userSig: currentPsbt.getSig(transactionInputIndex, { address }),
                        contractInputIndexVal: -1n,
                    },
                    options.claimedGuardStates?.[inputIndex] || guard.state,
                    BigInt(options.guardInputIndexes?.[inputIndex] ?? guardInputIndex),
                    getBackTraceInfo(trace.prevTxHex, trace.prevPrevTxHex, trace.prevTxInput),
                );
            };
            ftInvokes[transactionInputIndex] = invokeFtUnlock;
            captureOrder.push(transactionInputIndex);
            psbt.updateCovenantInput(transactionInputIndex, input, {
                invokeMethod: invokeFtUnlock,
            });
        });

        const ftStates = fill<CAT20State, typeof TX_INPUT_COUNT_MAX>(
            { ownerAddr: toByteString(''), amount: 0n },
            TX_INPUT_COUNT_MAX,
        );
        tracedInputs.forEach((input, index) => {
            ftStates[index + (options.wrongGuardBacktrace ? 1 : 0)] = { ...input.token.state };
        });
        options.mutateFtStates?.(ftStates);

        const invokeGuardUnlock = (
            contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes,
            currentPsbt: ExtPsbt,
            inputIndex = guardInputIndex,
        ) => {
            const owners = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            const amounts = fill(0n, STATE_OUTPUT_COUNT_MAX);
            const indexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            outputTokens.forEach((output, typeIndex) => {
                if (output) {
                    owners[typeIndex] = output.state.ownerAddr;
                    amounts[typeIndex] = output.state.amount;
                    indexes[typeIndex] = BigInt(typeIndex);
                }
            });
            if (options.nonTokenOutputCollision) {
                owners[uniqueInputs.length] = uniqueInputs[0].token.lockingScriptHex;
            }
            options.outputIndexOverrides?.forEach((value, index) => {
                if (value !== undefined) {
                    indexes[index] = value;
                }
            });
            const satoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            getOutputSatoshisList(currentPsbt)
                .slice(1)
                .forEach((value, index) => {
                    satoshis[index] = value;
                });
            unlockCAT20Guard(
                contract,
                owners,
                amounts,
                indexes,
                satoshis,
                ftStates,
                BigInt(currentPsbt.txOutputs.length - 1),
                options.deployerArgs?.(inputIndex, currentPsbt) ?? {
                    userPubKeyPrefix: pubKeyPrefixValue,
                    userXOnlyPubKey: xOnlyPubKey,
                    userSig: currentPsbt.getSig(inputIndex, { address }),
                    contractInputIndexVal: -1n,
                },
            );
        };
        captureOrder.push(guardInputIndex);
        psbt.updateCovenantInput(guardInputIndex, guard, {
            contractAlias: guard.selectedAlias,
            invokeMethod: (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, currentPsbt: ExtPsbt) => {
                invokedContracts[guardInputIndex] = contract;
                invokeGuardUnlock(contract, currentPsbt);
            },
        });
        if (options.additionalGuard) {
            const additionalGuardInputIndex = guardInputIndex + 1;
            captureOrder.push(additionalGuardInputIndex);
            psbt.updateCovenantInput(additionalGuardInputIndex, options.additionalGuard, {
                contractAlias: options.additionalGuard.selectedAlias,
                invokeMethod: (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, currentPsbt: ExtPsbt) => {
                    invokedContracts[additionalGuardInputIndex] = contract;
                    invokeGuardUnlock(contract, currentPsbt, additionalGuardInputIndex);
                },
            });
        }

        const leaf = psbt.data.inputs[guardInputIndex].tapLeafScript![0];
        const psbtLeaf = {
            script: Buffer.from(leaf.script),
            controlBlock: Buffer.from(leaf.controlBlock),
        };
        options.mutateOutputs?.(psbt);
        const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signed));
        if (options.captureRawWitnesses) {
            // attacker path: re-run each unlock now that real signatures are
            // available — the @method decorator materializes the witness
            // (extendMethodArgs) and skips the method body while the psbt is
            // not finalizing, so even a forged state gets a fully signed
            // witness. Attach the captured witnesses directly: no simulation
            // runs anywhere in this transaction.
            for (const inputIndex of captureOrder) {
                if (inputIndex >= guardInputIndex) {
                    invokeGuardUnlock(
                        invokedContracts[inputIndex] as CAT20Guard1TokenType | CAT20Guard2TokenTypes,
                        psbt,
                        inputIndex,
                    );
                } else {
                    ftInvokes[inputIndex](invokedContracts[inputIndex] as CAT20, psbt);
                }
                rawWitnesses[inputIndex] = (
                    invokedContracts[inputIndex] as CAT20 | CAT20Guard1TokenType | CAT20Guard2TokenTypes
                ).methodCallToWitness();
            }
            for (const inputIndex of captureOrder) {
                psbt.finalizeInput(inputIndex, () => ({
                    finalScriptWitness: witnessStackToScriptWitness(rawWitnesses[inputIndex]),
                }));
            }
            return { psbt, guard, guardInputIndex, psbtLeaf, rawWitnesses, outputTokens };
        }
        psbt.finalizeAllInputs();
        return { psbt, guard, guardInputIndex, psbtLeaf, outputTokens };
    }

    function traced(token: TestFt): TracedCAT20Token[] {
        return token.tracedUtxos;
    }

    // Every token output carries exactly its covenant script and state
    // hash at 1..n (output 0 is the state root); no other output carries state.
    function expectSpendOutputs(result: SpendResult) {
        const expected = result.outputTokens.filter((token) => token !== undefined) as CAT20Covenant[];
        expected.forEach((token, i) => {
            const outputIndex = i + 1;
            expect(Buffer.from(result.psbt.txOutputs[outputIndex].script).toString('hex')).to.eq(token.lockingScriptHex);
            expect(result.psbt.getTxoStateHashes()[outputIndex - 1]).to.eq(token.stateHash);
        });
        const expectedScripts = new Set(expected.map((token) => token.lockingScriptHex));
        result.psbt.txOutputs.forEach((output, i) => {
            if (!expectedScripts.has(Buffer.from(output.script).toString('hex'))) {
                expect(result.psbt.getTxoStateHashes()[i - 1] ?? '').to.eq('');
            }
        });
    }

    function expectWitness(result: SpendResult, expectedAlias: CAT20GuardAlias) {
        const { psbt, guard, guardInputIndex } = result;
        expect(guard.selectedAlias).to.equal(expectedAlias);
        expect(guard.stateHash).to.equal(CAT20GuardStateLib.stateHash(guard.state));
        const selected = guard.getSubContract(expectedAlias)!;
        const selectedScript = Buffer.from(selected.lockingScript.toHex(), 'hex');
        const selectedControl = Buffer.from(selected.controlBlock, 'hex');
        expect(result.psbtLeaf.script.equals(selectedScript)).to.be.true;
        expect(result.psbtLeaf.controlBlock.equals(selectedControl)).to.be.true;

        const witness = psbt.extractTransaction(true).ins[guardInputIndex].witness.map((value) => Buffer.from(value));
        expect(witness[witness.length - 2].equals(selectedScript)).to.be.true;
        expect(witness[witness.length - 1].equals(selectedControl)).to.be.true;
        for (const alias of ['guard1TokenType', 'guard2TokenTypes'] as const) {
            if (alias === expectedAlias) continue;
            const otherScript = Buffer.from(guard.getSubContract(alias)!.lockingScript.toHex(), 'hex');
            expect(witness.some((element) => element.equals(otherScript))).to.be.false;
        }
        for (let inputIndex = 0; inputIndex <= guardInputIndex; inputIndex++) {
            expect(bvmVerify(psbt, inputIndex)).to.be.true;
        }
    }

    it('routes a single-token burn to guard2TokenTypes and spends it there', async () => {
        const result = await buildSpend(traced(tokenTypes[0]), { burnAmounts: [1n] });
        expect(result.guard.state.tokenBurnAmounts[0]).to.equal(1n);
        expectWitness(result, 'guard2TokenTypes');
        expectSpendOutputs(result);
    });

    it('spends two real CAT20 inputs through guard2TokenTypes', async () => {
        const inputs = tokenTypes.slice(0, 2).flatMap(traced);
        const result = await buildSpend(inputs);
        expectWitness(result, 'guard2TokenTypes');
        expectSpendOutputs(result);
    });

    it('spends one type through Guard1 and Guard2 with their intended states', async () => {
        const oneThroughGuard1 = await buildSpend(traced(tokenTypes[0]), { alias: 'guard1TokenType' });
        expectWitness(oneThroughGuard1, 'guard1TokenType');
        const oneThroughGuard2 = await buildSpend(traced(tokenTypes[0]), { alias: 'guard2TokenTypes' });
        expectWitness(oneThroughGuard2, 'guard2TokenTypes');
        expectSpendOutputs(oneThroughGuard1);
        expectSpendOutputs(oneThroughGuard2);
        expect(oneThroughGuard1.guard.stateHash).to.not.equal(oneThroughGuard2.guard.stateHash);
    });

    it('uses the same two-slot state hash on every explicitly selected leaf', () => {
        const state = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        state.tokenScripts[0] = tokenTypes[0].tracedUtxos[0].token.lockingScriptHex;
        state.tokenAmounts[0] = 11n;
        const expected = CAT20GuardStateLib.stateHash(state);
        for (const alias of ['guard1TokenType', 'guard2TokenTypes'] as const) {
            const guard = new CAT20GuardCovenant(state, undefined, alias);
            expect(guard.stateHash).to.equal(expected);
            expect(guard.getSubContract(alias)!.getStateType()).to.equal(
                guard.getSubContract('guard1TokenType')!.getStateType(),
            );
            expect(guard.state.tokenScripts.length).to.equal(2);
            expect(guard.state.tokenAmounts.length).to.equal(2);
            expect(guard.state.tokenBurnAmounts.length).to.equal(2);
        }
    });

    it('rejects an unknown alias and alias/script mismatch', async () => {
        const state = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        state.tokenScripts[0] = tokenTypes[0].tracedUtxos[0].token.lockingScriptHex;
        state.tokenAmounts[0] = 11n;
        expect(() => new CAT20GuardCovenant(state, undefined, 'unknown' as CAT20GuardAlias)).to.throw(
            'Unknown CAT20Guard alias',
        );
        const guard = new CAT20GuardCovenant(state);
        const funding = new ExtPsbt()
            .spendUTXO(getDummyUtxo(address))
            .addCovenantOutput(guard, 1e8)
            .seal();
        guard.bindToUtxo(funding.getStatefulCovenantUtxo(1));
        const psbt = new ExtPsbt().addCovenantInput(guard, 'guard2TokenTypes');
        expect(() =>
            psbt.updateCovenantInput(0, guard, {
                contractAlias: 'guard1TokenType',
                invokeMethod: () => undefined,
            }),
        ).to.throw('tapLeafScript not match');
        expect(() => new ExtPsbt().addCovenantInput(guard, 'unknown')).to.throw("SubContract 'unknown' not found");
    });

    it('rejects state tampering after the Guard output is committed', async () => {
        await expect(
            buildSpend(traced(tokenTypes[0]), {
                afterGuardSeal: (guard) => {
                    guard.state.tokenAmounts[0] += 1n;
                },
            }),
        ).to.be.rejectedWith(/Execution failed|Failed to finalize/);
    });

    it('rejects invalid amounts, indexes, placeholders and duplicate scripts', async () => {
        await expect(buildSpend(traced(tokenTypes[0]), { outputAmounts: [12n] })).to.be.rejectedWith(
            /Execution failed|Failed to finalize/,
        );
        await expect(
            buildSpend(traced(tokenTypes[0]), { burnAmounts: [1n], outputAmounts: [11n] }),
        ).to.be.rejectedWith(/Execution failed|Failed to finalize/);
        await expect(
            buildSpend(traced(tokenTypes[0]), {
                mutateGuardState: (state) => {
                    state.tokenScriptIndexes[0] = 1n;
                },
            }),
        ).to.be.rejectedWith(/Execution failed|Failed to finalize/);
        await expect(
            buildSpend(traced(tokenTypes[0]), {
                mutateGuardState: (state) => {
                    state.tokenAmounts[1] = 1n;
                },
            }),
        ).to.be.rejectedWith(/Execution failed|Failed to finalize/);

        const twoInputs = tokenTypes.slice(0, 2).flatMap(traced);
        await expect(
            buildSpend(twoInputs, {
                mutateGuardState: (state) => {
                    state.tokenScripts[1] = state.tokenScripts[0];
                },
            }),
        ).to.be.rejectedWith(/Execution failed|Failed to finalize/);
        await expect(
            buildSpend(twoInputs, {
                mutateGuardState: (state) => {
                    state.tokenScripts[1] = 'fe';
                },
            }),
        ).to.be.rejectedWith(/Execution failed|Failed to finalize/);
    });

    it('rejects the shared security-negative corpus on both leaves', async () => {
        const twoInputs = tokenTypes.slice(0, 2).flatMap(traced);
        const corpus: Array<{ inputs: TracedCAT20Token[]; options: SpendOptions }> = [
            { inputs: traced(tokenTypes[0]), options: { outputAmounts: [12n] } },
            {
                inputs: traced(tokenTypes[0]),
                options: {
                    mutateGuardState: (state) => {
                        state.tokenScriptIndexes[0] = 1n;
                    },
                },
            },
            {
                inputs: traced(tokenTypes[0]),
                options: {
                    mutateGuardState: (state) => {
                        state.tokenAmounts[1] = 1n;
                    },
                },
            },
            {
                inputs: twoInputs,
                options: {
                    mutateGuardState: (state) => {
                        state.tokenScripts[1] = state.tokenScripts[0];
                    },
                },
            },
            {
                inputs: twoInputs,
                options: {
                    mutateGuardState: (state) => {
                        state.tokenScripts[1] = 'fe';
                    },
                },
            },
            {
                // S5, chain level: an index pointing past the last slot (a
                // would-be third token type) must not verify on either leaf.
                inputs: twoInputs,
                options: {
                    mutateGuardState: (state) => {
                        state.tokenScriptIndexes[0] = 2n;
                    },
                },
            },
        ];
        for (const { inputs, options } of corpus) {
            await expect(buildSpend(inputs, options)).to.be.rejectedWith(/Execution failed|Failed to finalize/);
            // single-type corpus cases additionally checked on the other leaf
            // (the two-type cases cannot fit guard1TokenType by capacity)
            if (inputs.every((input) => input.token.lockingScriptHex === inputs[0].token.lockingScriptHex)) {
                const otherAlias = 'guard2TokenTypes' as CAT20GuardAlias;
                await expect(
                    buildSpend(inputs, { ...options, alias: otherAlias }),
                ).to.be.rejectedWith(/Execution failed|Failed to finalize/);
            }
        }
    });

    // C8 (plan v0.9): the corpus above only proves the TS simulation layer
    // rejects. The tests below run the S5/S3 corpus as attacker transactions:
    // the mutated state is funded into the guard UTXO and handed to both the
    // CAT20 and the guard unlock, the fully-signed witnesses are materialized
    // without executing any @method body and attached directly, and the
    // compiled scripts must still reject on the bitcoin VM.
    it('control: raw-witness attachment of an honest two-type spend verifies on the script VM', async () => {
        const twoInputs = tokenTypes.slice(0, 2).flatMap(traced);
        const { psbt, guardInputIndex } = await buildSpend(twoInputs, { captureRawWitnesses: true });
        // anchors the rejection tests below: a transaction finalized by
        // attaching captured witnesses directly is well-formed and verifies
        for (let i = 0; i <= guardInputIndex; i++) {
            expect(bvmVerify(psbt, i), `input ${i} should verify on the script VM`).to.equal(true);
        }
    });

    it('script VM rejects S5 attacker witnesses: tokenScriptIndex pointing past the last slot', async () => {
        const twoInputs = tokenTypes.slice(0, 2).flatMap(traced);
        const { psbt, guardInputIndex } = await buildSpend(twoInputs, {
            captureRawWitnesses: true,
            mutateGuardState: (state) => {
                state.tokenScriptIndexes[0] = 2n;
            },
        });
        // collect every verdict before asserting so a failure reports which
        // inputs verified instead of stopping at the first one
        const verdicts: Array<true | string> = [];
        for (let i = 0; i <= guardInputIndex; i++) {
            verdicts.push(bvmVerify(psbt, i));
            console.log(`S5 script VM verdict (input ${i}):`, verdicts[i]);
        }
        expect(bvmVerify(psbt, guardInputIndex), 'the guard must reject the out-of-range tokenScriptIndex').to.not.equal(true);
    });

    it('script VM rejects S3 attacker witnesses: both slots carrying the same token script', async () => {
        const twoInputs = tokenTypes.slice(0, 2).flatMap(traced);
        const { psbt, guardInputIndex } = await buildSpend(twoInputs, {
            captureRawWitnesses: true,
            mutateGuardState: (state) => {
                state.tokenScripts[1] = state.tokenScripts[0];
            },
        });
        const verdicts: Array<true | string> = [];
        for (let i = 0; i <= guardInputIndex; i++) {
            verdicts.push(bvmVerify(psbt, i));
            console.log(`S3 script VM verdict (input ${i}):`, verdicts[i]);
        }
        expect(bvmVerify(psbt, guardInputIndex), 'the guard must reject duplicate token scripts').to.not.equal(true);
    });

    it('script VM rejects S3 attacker witnesses: non-placeholder one-byte token script', async () => {
        const twoInputs = tokenTypes.slice(0, 2).flatMap(traced);
        const { psbt, guardInputIndex } = await buildSpend(twoInputs, {
            captureRawWitnesses: true,
            mutateGuardState: (state) => {
                state.tokenScripts[1] = '00';
            },
        });
        expect(bvmVerify(psbt, guardInputIndex), 'the guard must reject the one-byte token script').to.not.equal(true);
    });

    it('rejects -2 output indexes on Guard1 and Guard2', async () => {
        const oneInput = traced(tokenTypes[0]);
        const twoInputs = tokenTypes.slice(0, 2).flatMap(traced);
        const cases: Array<[TracedCAT20Token[], CAT20GuardAlias]> = [
            [oneInput, 'guard1TokenType'],
            [twoInputs, 'guard2TokenTypes'],
        ];
        for (const [inputs, alias] of cases) {
            await expect(
                buildSpend(inputs, { alias, outputIndexOverrides: [-2n] }),
            ).to.be.rejectedWith(/Execution failed|Failed to finalize/);
        }
    });

    it('rejects forged burn, wrong Guard backtrace and non-token output collisions on every leaf', async () => {
        const oneInput = traced(tokenTypes[0]);
        const twoInputs = tokenTypes.slice(0, 2).flatMap(traced);
        const cases: Array<[TracedCAT20Token[], CAT20GuardAlias]> = [
            [oneInput, 'guard1TokenType'],
            [twoInputs, 'guard2TokenTypes'],
        ];
        for (const [inputs, alias] of cases) {
            const guardFailure = /Execution failed|Failed to finalize/;
            const burnAmounts = inputs.map(() => 1n);
            const outputAmounts = inputs.map((input) => input.token.state.amount);
            await expect(
                buildSpend(inputs, { alias, burnAmounts, outputAmounts }),
                `${alias} forged burn`,
            ).to.be.rejectedWith(guardFailure);
            await expect(
                buildSpend(inputs, { alias, wrongGuardBacktrace: true }),
                `${alias} wrong Guard backtrace`,
            ).to.be.rejectedWith('Failed to finalize input 0: Execution failed');
            await expect(
                buildSpend(inputs, { alias, nonTokenOutputCollision: true }),
                `${alias} non-token output collision`,
            ).to.be.rejectedWith(guardFailure);
        }
    });

    it('rejects added, deleted and script-mutated transaction outputs on every leaf', async () => {
        const oneInput = traced(tokenTypes[0]);
        const twoInputs = tokenTypes.slice(0, 2).flatMap(traced);
        const cases: Array<[TracedCAT20Token[], CAT20GuardAlias]> = [
            [oneInput, 'guard1TokenType'],
            [twoInputs, 'guard2TokenTypes'],
        ];
        const mutableOutputs = (psbt: ExtPsbt) =>
            (
                psbt as unknown as {
                    __CACHE: { __TX: { outs: Array<{ script: Buffer; value: bigint }> } };
                }
            ).__CACHE.__TX.outs;
        const mutations: Array<(psbt: ExtPsbt) => void> = [
            (psbt) => {
                psbt.addOutput({ script: Buffer.from('51', 'hex'), value: 1n });
            },
            (psbt) => {
                mutableOutputs(psbt).pop();
            },
            (psbt) => {
                mutableOutputs(psbt)[1].script = Buffer.from('51', 'hex');
            },
        ];
        for (const [inputs, alias] of cases) {
            for (const [mutationIndex, mutateOutputs] of mutations.entries()) {
                await expect(
                    buildSpend(inputs, { alias, mutateOutputs }),
                    `${alias} mutation=${mutationIndex}`,
                ).to.be.rejectedWith(/Execution failed|Failed to finalize/);
            }
        }
    });

    it('rejects real 1+2 inputs claiming the 257+2 collision-shaped output on Guard2', async () => {
        const inputs = collisionTokens.flatMap(traced);
        for (const alias of ['guard2TokenTypes'] as const) {
            await expect(
                buildSpend(inputs, {
                    alias,
                    outputAmounts: [257n, 2n],
                    mutateGuardState: (state) => {
                        state.tokenAmounts[0] = 257n;
                        state.tokenAmounts[1] = 2n;
                    },
                    mutateFtStates: (states) => {
                        states[0].amount = 257n;
                    },
                }),
            ).to.be.rejectedWith(/Execution failed|Failed to finalize/);
        }
    });

    it('rejects the 1+2 to 259 shape when only CAT20 claimed states differ', async () => {
        const inputs = collisionTokens.flatMap(traced);
        const guardClaim = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        inputs.forEach((input, index) => {
            guardClaim.tokenScripts[index] = input.token.lockingScriptHex;
            guardClaim.tokenScriptIndexes[index] = BigInt(index);
            guardClaim.inputStateHashes[index] = CAT20StateLib.stateHash(input.token.state);
        });
        guardClaim.tokenAmounts[0] = 1n;
        guardClaim.tokenAmounts[1] = 513n;
        await expect(
            buildSpend(inputs, {
                outputAmounts: [257n, 2n],
                mutateGuardState: (state) => {
                    state.tokenAmounts[0] = 257n;
                    state.tokenAmounts[1] = 2n;
                },
                claimedGuardStates: [guardClaim, undefined],
            }),
        ).to.be.rejectedWith(/Execution failed|Failed to finalize/);
    });

    it('rejects replacement of inputStateHashes with the forged CAT20 state hash', async () => {
        const inputs = collisionTokens.flatMap(traced);
        const forged = { ...inputs[0].token.state, amount: 257n };
        await expect(
            buildSpend(inputs, {
                outputAmounts: [257n, 2n],
                mutateGuardState: (state) => {
                    state.tokenAmounts[0] = 257n;
                    state.tokenAmounts[1] = 2n;
                    state.inputStateHashes[0] = CAT20StateLib.stateHash(forged);
                },
                mutateFtStates: (states) => {
                    states[0] = forged;
                },
            }),
        ).to.be.rejectedWith(/Execution failed|Failed to finalize/);
    });

    it('rejects mutation of the real input amount against its committed previous output', async () => {
        const inputs = collisionTokens.flatMap(traced);
        const forged = { ...inputs[0].token.state, amount: 257n };
        await expect(
            buildSpend(inputs, {
                outputAmounts: [257n, 2n],
                inputStateOverrides: [forged, undefined],
                mutateGuardState: (state) => {
                    state.tokenAmounts[0] = 257n;
                    state.tokenAmounts[1] = 2n;
                    state.inputStateHashes[0] = CAT20StateLib.stateHash(forged);
                },
            }),
        ).to.be.rejectedWith(/Execution failed|Failed to finalize/);
    });

    it('rejects the single UTXO 1 to 131329 attack shape', async () => {
        const input = traced(singleToken)[0];
        await expect(
            buildSpend([input], {
                outputAmounts: [131329n],
                mutateGuardState: (state) => {
                    state.tokenAmounts[0] = 131329n;
                },
                mutateFtStates: (states) => {
                    states[0].amount = 131329n;
                },
            }),
        ).to.be.rejectedWith(/Execution failed|Failed to finalize/);
    });

    it('rejects the exact single-UTXO A/B/C collision fixture independently of the isolated mutation', async () => {
        const input = traced(singleToken)[0];
        const stateA = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        stateA.tokenScripts[0] = input.token.lockingScriptHex;
        stateA.tokenScriptIndexes[0] = 0n;
        stateA.inputStateHashes[0] = CAT20StateLib.stateHash(input.token.state);
        stateA.tokenAmounts[0] = 131329n;

        const stateB = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        stateB.tokenScripts[0] = input.token.lockingScriptHex;
        stateB.tokenScriptIndexes[0] = 0n;
        stateB.inputStateHashes[0] = CAT20StateLib.stateHash(input.token.state);
        stateB.tokenAmounts[0] = 1n;
        stateB.tokenAmounts[1] = 513n;
        const stateC = stateA;
        expect(int32ToByteString(131329n)).to.equal('010102');
        expect(int32ToByteString(1n) + int32ToByteString(513n)).to.equal('010102');
        expect(CAT20GuardStateLib.stateHash(stateA)).to.not.equal(CAT20GuardStateLib.stateHash(stateB));

        await expect(
            buildSpend([input], {
                outputAmounts: [131329n],
                claimedGuardStates: [stateB],
                mutateGuardState: (state) => {
                    state.tokenAmounts[0] = 131329n;
                },
                mutateFtStates: (states) => {
                    states[0].amount = stateC.tokenAmounts[0];
                },
            }),
        ).to.be.rejectedWith(/Execution failed|Failed to finalize/);
    });

    it('spends a real CAT20 input at 2^31-1 through guard1TokenType', async () => {
        const maximum = await createFt([2147483647n], address, 'guard-tree-int32-max');
        const result = await buildSpend(traced(maximum));
        expectWitness(result, 'guard1TokenType');
        expectSpendOutputs(result);
    });

    it('rejects real CAT20 construction outside the VM Int32 domain', async () => {
        for (const [index, amount] of [
            2147483648n,
            -2147483648n,
            4294967295n,
            4294967296n,
            4294967297n,
            8589934593n,
            9007199254740992n,
            9007199254740993n,
        ].entries()) {
            await expect(createFt([amount], address, `guard-tree-outside-${index}`)).to.be.rejectedWith(
                'int32 out of range',
            );
        }
    });

    it('T3a: rejects an unreported token input on simulation and VM', async () => {
        const options = {
            outputAmounts: [11n],
        };
        const simulatedInputs = (await createFt([11n, 11n], address, 'guard-tree-t3a-sim')).tracedUtxos;
        await expect(buildSpend(simulatedInputs, options)).to.be.rejectedWith(/Execution failed|Failed to finalize/);
        const inputs = (await createFt([11n, 11n], address, 'guard-tree-t3a-vm')).tracedUtxos;
        const { psbt, guardInputIndex } = await buildSpend(inputs, {
            ...options,
            captureRawWitnesses: true,
        });
        expect(bvmVerify(psbt, guardInputIndex)).to.not.equal(true);
    });

    it('T3b: rejects an unlisted token-script output on simulation and VM', async () => {
        const options = {
            nonTokenOutputCollision: true,
        };
        await expect(buildSpend(traced(tokenTypes[0]), options)).to.be.rejectedWith(
            /Execution failed|Failed to finalize/,
        );
        const { psbt, guardInputIndex } = await buildSpend(traced(tokenTypes[0]), {
            ...options,
            captureRawWitnesses: true,
        });
        expect(bvmVerify(psbt, guardInputIndex)).to.not.equal(true);
    });

    it('T4: rejects an empty contract-owned guard through guard2 on simulation and VM', async () => {
        await expect(
            buildSpend(traced(tokenTypes[0]), {
                alias: 'guard2TokenTypes',
                mutateGuardState: (state) => {
                    state.tokenAmounts[0] = 0n;
                    state.inputStateHashes[0] = '';
                    state.tokenScriptIndexes[0] = -1n;
                    state.deployerAddr = '55'.repeat(20);
                },
            }),
        ).to.be.rejectedWith(/Execution failed|Failed to finalize/);
        const { psbt, guardInputIndex } = await buildSpend(traced(tokenTypes[0]), {
            alias: 'guard2TokenTypes',
            captureRawWitnesses: true,
            mutateGuardState: (state) => {
                state.tokenAmounts[0] = 0n;
                state.inputStateHashes[0] = '';
                state.tokenScriptIndexes[0] = -1n;
                state.deployerAddr = '55'.repeat(20);
            },
        });
        expect(bvmVerify(psbt, guardInputIndex)).to.not.equal(true);
    });

    it('T5: rejects an [A,B] empty guard used by the B token on simulation and VM', async () => {
        const options = {
            alias: 'guard1TokenType' as const,
            afterGuardConstruction: (state: CAT20GuardConstState) => {
                state.tokenScripts[0] = tokenTypes[0].tracedUtxos[0].token.lockingScriptHex;
                state.tokenScripts[1] = tokenTypes[1].tracedUtxos[0].token.lockingScriptHex;
            },
        };
        await expect(buildSpend(traced(tokenTypes[1]), options)).to.be.rejectedWith(
            /Execution failed|Failed to finalize/,
        );
        const { psbt, guardInputIndex } = await buildSpend(traced(tokenTypes[1]), {
            ...options,
            captureRawWitnesses: true,
        });
        const verdicts = [bvmVerify(psbt, 0), bvmVerify(psbt, guardInputIndex)];
        console.log('T5 verdicts', verdicts);
        expect(verdicts.every((verdict) => verdict === true)).to.be.false;
    });

    it('T8: spends five token inputs plus one guard with mixed non-token slots', async () => {
        const many = await createFt([1n, 2n, 3n, 4n, 5n], address, 'guard-tree-six-inputs');
        const result = await buildSpend(traced(many));
        expectWitness(result, 'guard1TokenType');
        expectSpendOutputs(result);
    });

    async function buildT7Spend(label: string, outputAmount: bigint, captureRawWitnesses: boolean) {
        const inputs = (await createFt([11n, 22n], address, label)).tracedUtxos;
        const ordinaryState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        ordinaryState.tokenScripts[0] = inputs[1].token.lockingScriptHex;
        ordinaryState.tokenAmounts[0] = 22n;
        ordinaryState.tokenScriptIndexes[1] = 0n;
        ordinaryState.inputStateHashes[1] = CAT20StateLib.stateHash(inputs[1].token.state);
        ordinaryState.deployerAddr = toTokenAddress(address);
        const ordinaryGuard = new CAT20GuardCovenant(ordinaryState, undefined, 'guard2TokenTypes');
        return buildSpend(inputs, {
            additionalGuard: ordinaryGuard,
            claimedGuardStates: [undefined, ordinaryState],
            guardInputIndexes: [inputs.length, inputs.length + 1],
            outputAmounts: [outputAmount],
            captureRawWitnesses,
        });
    }

    it('T7a: rejects two guards when guard1 would hide an input', async () => {
        await expect(buildT7Spend('guard-tree-t7a-sim', 22n, false)).to.be.rejectedWith(
            /Execution failed|Failed to finalize/,
        );
        const { psbt, guardInputIndex } = await buildT7Spend('guard-tree-t7a-vm', 22n, true);
        const verdicts = [
            bvmVerify(psbt, 0),
            bvmVerify(psbt, 1),
            bvmVerify(psbt, guardInputIndex),
            bvmVerify(psbt, guardInputIndex + 1),
        ];
        console.log('T7a verdicts', verdicts);
        expect(verdicts.every((verdict) => verdict === true)).to.be.false;
    });

    it('T7b: rejects two guards when guard2 would hide an input', async () => {
        await expect(buildT7Spend('guard-tree-t7b-sim', 33n, false)).to.be.rejectedWith(
            /Execution failed|Failed to finalize/,
        );
        const { psbt, guardInputIndex } = await buildT7Spend('guard-tree-t7b-vm', 33n, true);
        const verdicts = [
            bvmVerify(psbt, 0),
            bvmVerify(psbt, 1),
            bvmVerify(psbt, guardInputIndex),
            bvmVerify(psbt, guardInputIndex + 1),
        ];
        console.log('T7b verdicts', verdicts);
        expect(verdicts.every((verdict) => verdict === true)).to.be.false;
    });

    it('T9-1: rejects a non-deployer signature on simulation and VM', async () => {
        const options: SpendOptions = {
            deployerArgs: (_index: number, _psbt: ExtPsbt) => ({
                userPubKeyPrefix: pubKeyPrefixValue,
                userXOnlyPubKey: xOnlyPubKey,
                userSig: '00'.repeat(64) as unknown as Sig,
                contractInputIndexVal: -1n,
            }),
        };
        await expect(buildSpend(traced(tokenTypes[0]), options)).to.be.rejectedWith(/Execution failed|Failed to finalize/);
        const { psbt, guardInputIndex } = await buildSpend(traced(tokenTypes[0]), {
            ...options,
            captureRawWitnesses: true,
        });
        expect(bvmVerify(psbt, guardInputIndex)).to.not.equal(true);
    });

    it('T9-2: rejects a deployer signature replayed from another transaction', async () => {
        const first = await buildSpend(traced(tokenTypes[0]), {
            captureRawWitnesses: true,
        });
        const second = await buildSpend(traced(tokenTypes[0]), {
            captureRawWitnesses: true,
            outputAmounts: [10n],
        });
        second.psbt.data.inputs[second.guardInputIndex].finalScriptWitness = witnessStackToScriptWitness(
            first.rawWitnesses![second.guardInputIndex],
        );
        expect(bvmVerify(second.psbt, second.guardInputIndex)).to.not.equal(true);
    });

    it('T9-3: rejects a contract-owned guard without its owner contract input', async () => {
        const options: SpendOptions = {
            mutateGuardState: (state: CAT20GuardConstState) => {
                state.deployerAddr = '55'.repeat(20);
            },
            deployerArgs: (_index: number, _psbt: ExtPsbt) => ({
                userPubKeyPrefix: pubKeyPrefixValue,
                userXOnlyPubKey: xOnlyPubKey,
                userSig: '00'.repeat(64) as unknown as Sig,
                contractInputIndexVal: 0n,
            }),
        };
        await expect(buildSpend(traced(tokenTypes[0]), options)).to.be.rejectedWith(/Execution failed|Failed to finalize/);
        const { psbt, guardInputIndex } = await buildSpend(traced(tokenTypes[0]), {
            ...options,
            captureRawWitnesses: true,
        });
        expect(bvmVerify(psbt, guardInputIndex)).to.not.equal(true);
    });

    it('T9-4: rejects an out-of-range owner contract input position', async () => {
        const options: SpendOptions = {
            mutateGuardState: (state: CAT20GuardConstState) => {
                state.deployerAddr = '55'.repeat(20);
            },
            deployerArgs: (_index: number, _psbt: ExtPsbt) => ({
                userPubKeyPrefix: pubKeyPrefixValue,
                userXOnlyPubKey: xOnlyPubKey,
                userSig: '00'.repeat(64) as unknown as Sig,
                contractInputIndexVal: 99n,
            }),
        };
        await expect(buildSpend(traced(tokenTypes[0]), options)).to.be.rejectedWith(/Execution failed|Failed to finalize/);
        const { psbt, guardInputIndex } = await buildSpend(traced(tokenTypes[0]), {
            ...options,
            captureRawWitnesses: true,
        });
        expect(bvmVerify(psbt, guardInputIndex)).to.not.equal(true);
    });

    it('rejects under-capacity aliases, zero types and over-extended plain arrays', async () => {
        const twoTypeState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        twoTypeState.tokenScripts[0] = tokenTypes[0].tracedUtxos[0].token.lockingScriptHex;
        twoTypeState.tokenScripts[1] = tokenTypes[1].tracedUtxos[0].token.lockingScriptHex;
        twoTypeState.tokenAmounts[0] = 11n;
        twoTypeState.tokenAmounts[1] = 22n;
        expect(() => new CAT20GuardCovenant(twoTypeState, undefined, 'guard1TokenType')).to.throw('cannot hold 2');
        expect(() => new CAT20GuardCovenant(CAT20GuardCovenant.createEmptyState('00'.repeat(34)))).to.throw('at least one token type');

        const overExtended = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        overExtended.tokenScripts[0] = tokenTypes[0].tracedUtxos[0].token.lockingScriptHex;
        overExtended.tokenAmounts[0] = 11n;
        (overExtended.tokenScripts as string[]).push('5120' + '55'.repeat(32));
        expect(() => new CAT20GuardCovenant(overExtended)).to.throw('exactly');
        await expect(
            buildSpend(tokenTypes.flatMap(traced), {
                mutateGuardState: (state) => {
                    (state.tokenScripts as string[]).push('5120' + '55'.repeat(32));
                },
            }),
        ).to.be.rejectedWith('exactly');
    });
});
