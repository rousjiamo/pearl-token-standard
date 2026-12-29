import { expect } from 'chai';
import {
    bvmVerify,
    ExtPsbt,
    fill,
    getBackTraceInfo,
    PubKey,
    STATE_OUTPUT_COUNT_MAX,
    toByteString,
    TX_INPUT_COUNT_MAX,
} from '@scrypt-inc/scrypt-ts-btc';
import { CAT20Guard1TokenType, CAT20Guard2TokenTypes,
    catToXOnly,
    CAT20,
    CAT20Covenant,
    CAT20GuardCovenant,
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

// pre-C-shrink single-leaf CAT20Guard measurement pin (4-slot state, one fat leaf):
// the two-leaf tree must stay a strict improvement on both leaf+witness and vsize.
const LEGACY_MEASUREMENT = {
    one: { leafBytes: 20512, controlBlockBytes: 33, vsize: 8555 },
    two: { leafBytes: 20512, controlBlockBytes: 33, vsize: 11900 },
};

type Measurement = {
    alias: string;
    rawBytes: number;
    weight: number;
    vsize: number;
    maxWitnessBytes: number;
    leafBytes: number;
    controlBlockBytes: number;
    stateHash: string;
};

describe('Guard transaction measurement', () => {
    let address: string;
    let pubKeyPrefixValue: string;
    let xOnlyPubKey: PubKey;
    let tokenTypes: TestFt[];

    before(async () => {
        loadAllArtifacts();
        address = await testSigner.getAddress();
        const publicKey = await testSigner.getPublicKey();
        const p2tr = isP2TR(address);
        pubKeyPrefixValue = p2tr ? '' : pubKeyPrefix(publicKey);
        xOnlyPubKey = PubKey(catToXOnly(publicKey, p2tr));
        tokenTypes = [];
        for (const [index, amount] of [11n, 22n].entries()) {
            tokenTypes.push(await createFt([amount], address, `guard-measure-${index}`));
        }
    });

    async function measure(tracedInputs: TracedCAT20Token[]): Promise<Measurement> {
        const uniqueInputs = tracedInputs.filter(
            (input, index) =>
                tracedInputs.findIndex((candidate) => candidate.token.lockingScriptHex === input.token.lockingScriptHex) ===
                index,
        );
        const guardState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        guardState.deployerAddr = toTokenAddress(address);
        const outputAmounts = uniqueInputs.map((input) =>
            tracedInputs
                .filter((candidate) => candidate.token.lockingScriptHex === input.token.lockingScriptHex)
                .reduce((sum, candidate) => sum + candidate.token.state.amount, 0n),
        );
        uniqueInputs.forEach((input, typeIndex) => {
            guardState.tokenScripts[typeIndex] = input.token.lockingScriptHex;
            guardState.tokenAmounts[typeIndex] = outputAmounts[typeIndex];
        });
        tracedInputs.forEach((input, inputIndex) => {
            const typeIndex = uniqueInputs.findIndex(
                (candidate) => candidate.token.lockingScriptHex === input.token.lockingScriptHex,
            );
            guardState.tokenScriptIndexes[inputIndex] = BigInt(typeIndex);
            guardState.inputStateHashes[inputIndex] = CAT20StateLib.stateHash(input.token.state);
        });

        const guard = new CAT20GuardCovenant(guardState);
        const selectedAlias = guard.selectedAlias;
        if (selectedAlias === 'guard1TokenType') {
            guardState.tokenAmounts = fill(0n, 2);
            guardState.tokenBurnAmounts = fill(0n, 2);
            guardState.inputStateHashes = fill('', TX_INPUT_COUNT_MAX);
            guardState.tokenScriptIndexes = fill(-1n, TX_INPUT_COUNT_MAX);
        }
        const guardFunding = new ExtPsbt()
            .spendUTXO(getDummyUtxo(address))
            .addCovenantOutput(guard, 1e8)
            .seal();
        const signedGuardFunding = await testSigner.signPsbt(guardFunding.toHex(), guardFunding.psbtOptions());
        guardFunding.combine(ExtPsbt.fromHex(signedGuardFunding)).finalizeAllInputs();

        const outputTokens = uniqueInputs.map(
            (input, typeIndex) =>
                new CAT20Covenant(input.token.minterAddr, {
                    ownerAddr: input.token.state.ownerAddr,
                    amount: outputAmounts[typeIndex],
                }),
        );
        const psbt = new ExtPsbt();
        outputTokens.forEach((output) => psbt.addCovenantOutput(output, Postage.TOKEN_POSTAGE));
        const inputTokens = tracedInputs.map((input) => input.token);
        inputTokens.forEach((input) => psbt.addCovenantInput(input));
        psbt.addCovenantInput(guard, selectedAlias);
        const guardInputIndex = tracedInputs.length;

        inputTokens.forEach((input, inputIndex) => {
            psbt.updateCovenantInput(inputIndex, input, {
                invokeMethod: (contract: CAT20, currentPsbt: ExtPsbt) => {
                    contract.unlock(
                        {
                            userPubKeyPrefix: pubKeyPrefixValue,
                            userXOnlyPubKey: xOnlyPubKey,
                            userSig: currentPsbt.getSig(inputIndex, { address }),
                            contractInputIndexVal: -1n,
                        },
                        guard.state,
                        BigInt(guardInputIndex),
                        getBackTraceInfo(
                            tracedInputs[inputIndex].trace.prevTxHex,
                            tracedInputs[inputIndex].trace.prevPrevTxHex,
                            tracedInputs[inputIndex].trace.prevTxInput,
                        ),
                    );
                },
            });
        });

        const ftStates = fill<CAT20State, typeof TX_INPUT_COUNT_MAX>(
            { ownerAddr: toByteString(''), amount: 0n },
            TX_INPUT_COUNT_MAX,
        );
        tracedInputs.forEach((input, index) => {
            ftStates[index] = { ...input.token.state };
        });
        psbt.updateCovenantInput(guardInputIndex, guard, {
            contractAlias: selectedAlias,
            invokeMethod: (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, currentPsbt: ExtPsbt) => {
                const owners = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
                const amounts = fill(0n, STATE_OUTPUT_COUNT_MAX);
                const indexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
                outputTokens.forEach((output, typeIndex) => {
                    owners[typeIndex] = output.state.ownerAddr;
                    amounts[typeIndex] = output.state.amount;
                    indexes[typeIndex] = BigInt(typeIndex);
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
                    {
                        userPubKeyPrefix: pubKeyPrefixValue,
                        userXOnlyPubKey: xOnlyPubKey,
                        userSig: currentPsbt.getSig(guardInputIndex, { address }),
                        contractInputIndexVal: -1n,
                    },
                );
            },
        });

        const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signed)).finalizeAllInputs();
        for (let inputIndex = 0; inputIndex <= guardInputIndex; inputIndex++) {
            expect(bvmVerify(psbt, inputIndex)).to.be.true;
        }

        const tx = psbt.extractTransaction(true);
        const witness = tx.ins[guardInputIndex].witness.map((value) => Buffer.from(value));
        const selected = guard.getSubContract(selectedAlias);
        const leafScript = Buffer.from(selected.lockingScript.toHex(), 'hex');
        const controlBlock = Buffer.from(selected.controlBlock, 'hex');
        expect(witness[witness.length - 2].equals(leafScript)).to.be.true;
        expect(witness[witness.length - 1].equals(controlBlock)).to.be.true;
        return {
            alias: selectedAlias,
            rawBytes: tx.byteLength(),
            weight: tx.weight(),
            vsize: tx.virtualSize(),
            maxWitnessBytes: Math.max(...witness.map((value) => value.length)),
            leafBytes: leafScript.length,
            controlBlockBytes: controlBlock.length,
            stateHash: guard.stateHash,
        };
    }

    it('measures reusable guard1 cost and guard2 improvement over the legacy pin', async () => {
        const one = await measure(tokenTypes[0].tracedUtxos);
        const two = await measure(tokenTypes.flatMap((token) => token.tracedUtxos));
        console.log(`GUARD_MEASURE ${JSON.stringify({ mode: 'tree', one, two })}`);
        expect(one.vsize).to.be.greaterThan(0);
        expect(two.leafBytes + two.controlBlockBytes).to.lessThan(
            LEGACY_MEASUREMENT.two.leafBytes + LEGACY_MEASUREMENT.two.controlBlockBytes,
        );
        expect(two.vsize).to.lessThan(LEGACY_MEASUREMENT.two.vsize);
        console.log(
            `GUARD_MEASURE ${JSON.stringify({
                mode: 'legacy-strict-improvement',
                one: {
                    leafControlSaved: 20545 - one.leafBytes - one.controlBlockBytes,
                    vsizeSaved: LEGACY_MEASUREMENT.one.vsize - one.vsize,
                },
                two: {
                    leafControlSaved: 20545 - two.leafBytes - two.controlBlockBytes,
                    vsizeSaved: LEGACY_MEASUREMENT.two.vsize - two.vsize,
                },
            })}`,
        );
    });
});
