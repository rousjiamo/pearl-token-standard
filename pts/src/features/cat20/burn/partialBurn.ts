import {
    ByteString,
    ChainProvider,
    ExtPsbt,
    FixedArray,
    Int32,
    PubKey,
    STATE_OUTPUT_COUNT_MAX,
    SupportedNetwork,
    TX_INPUT_COUNT_MAX,
    UTXO,
    UtxoProvider,
    Signer,
    fill,
    getBackTraceInfo,
    toByteString,
    uint8ArrayToHex,
} from '@scrypt-inc/scrypt-ts-btc';
import { Psbt } from '@scrypt-inc/bitcoinjs-lib';

import { CAT20Covenant, CAT20GuardCovenant, TracedCAT20Token, unlockCAT20Guard } from '../../../covenants/index.js';
import {
    CAT20Utxo,
    Postage,
    assertSpendableCat20Owner,
    catToXOnly,
    emptyOutputByteStrings,
    filterFeeUtxos,
    isP2TR,
    pubKeyPrefix,
    toTokenAddress,
} from '../../../lib/index.js';
import { CAT20, CAT20Guard1TokenType, CAT20Guard2TokenTypes, CAT20State } from '../../../contracts/index.js';

/**
 * Partial burn: burn `burnAmount` of one CAT20 token and send what is left of the spent inputs to
 * `receivers`, with the remainder (if any) back to `tokenChangeAddress`.
 *
 * It is the burn of {@link burn} with the outputs of {@link singleSend}: the spent inputs go through a
 * guard first (guard transaction), and the transaction that spends the guard burns the burn amount and
 * creates a token output for every receiver. Because something is burned the guard is a guard2
 * (`CAT20Guard2TokenTypes`), so the guard's state records every token input by its state hash and the
 * burn amount: on chain, inputs = outputs + burn.
 *
 * No contract script is involved beyond the ones {@link burn} and {@link singleSend} already use.
 */
export interface PartialBurnReceiver {
    /** the token owner the output goes to (a P2TR or P2WPKH script, or a contract owner) */
    address: ByteString;
    amount: Int32;
}

/** The unsigned chain of a partial burn: the guard transaction, then the burn transaction. */
export interface PartialBurnConstruction {
    guardPsbt: ExtPsbt;
    burnPsbt: ExtPsbt;
    guard: CAT20GuardCovenant;
    /** token outputs of the burn transaction in output order (receiver 1, …, change last) */
    outputTokens: (CAT20Covenant | undefined)[];
    /** output index (1-based, after the state root) of the token change, -1 when there is none */
    changeTokenOutputIndex: number;
    tracableTokens: TracedCAT20Token[];
    utxos: UTXO[];
    changeAddress: string;
    pubkey: string;
}

/**
 * Sums and limits of a partial burn, checked before anything is read from the chain.
 * Returns the change amount, which may be zero.
 */
export function partialBurnAmounts(
    inputAmounts: bigint[],
    burnAmount: bigint,
    receivers: readonly PartialBurnReceiver[],
    hasChangeAddress: boolean,
): { input: bigint; outputs: bigint; change: bigint } {
    if (inputAmounts.length === 0) {
        throw new Error('No spent tokens');
    }
    if (inputAmounts.length + 2 > TX_INPUT_COUNT_MAX) {
        throw new Error(`Too many inputs that exceed the maximum input limit of ${TX_INPUT_COUNT_MAX}`);
    }
    if (burnAmount <= 0n) {
        throw new Error(`The burn amount must be positive (got ${burnAmount})`);
    }
    if (receivers.length + 1 > STATE_OUTPUT_COUNT_MAX) {
        throw new Error(`Too many token outputs that exceed the maximum output limit of ${STATE_OUTPUT_COUNT_MAX}`);
    }
    for (const receiver of receivers) {
        if (receiver.amount <= 0n) {
            throw new Error(`Invalid token amount ${receiver.amount} for a receiver`);
        }
    }
    const input = inputAmounts.reduce((sum, amount) => sum + amount, 0n);
    const outputs = receivers.reduce((sum, receiver) => sum + receiver.amount, 0n);
    const change = input - burnAmount - outputs;
    if (change < 0n) {
        throw new Error(`Insufficient token input amount: ${input} in, ${burnAmount} burned and ${outputs} sent`);
    }
    if (change > 0n && !hasChangeAddress) {
        throw new Error('Unbalanced token output amount, change address is missing');
    }
    return { input, outputs, change };
}

/**
 * Builds the guard state of a partial burn: the spent inputs recorded by state hash, and the burn amount.
 * The deployer is the user (their token address), who signs the guard input.
 */
export function createPartialBurnGuard(
    inputTokens: CAT20Covenant[],
    burnAmount: bigint,
    deployerAddr: ByteString,
): CAT20GuardCovenant {
    const guardState = CAT20GuardCovenant.createEmptyState(deployerAddr);
    guardState.tokenScripts[0] = inputTokens[0].lockingScriptHex;
    inputTokens.forEach((token, index) => {
        guardState.tokenScriptIndexes[index] = 0n;
        guardState.inputStateHashes[index] = CAT20.stateHash(token.state);
    });
    guardState.tokenAmounts[0] = inputTokens.reduce((sum, token) => sum + token.state.amount, 0n);
    // The burn is baked into the state BEFORE the guard is built: the leaf selection (any burn -> guard2) reads it here.
    guardState.tokenBurnAmounts[0] = burnAmount;
    return new CAT20GuardCovenant(guardState);
}

/**
 * Builds the two unsigned transactions of a partial burn. Nothing is signed or broadcast here.
 * @param signer the token owner, who signs every input of both transactions
 * @param utxoProvider PRL UTXOs of the owner for the miner fees
 * @param chainProvider raw transactions for the backtrace of the token inputs
 * @param minterAddr the minter address of the token
 * @param inputTokenUtxos the owner's token UTXOs to spend (all of them are spent)
 * @param burnAmount how much of the spent inputs is burned
 * @param receivers who gets what is not burned
 * @param tokenChangeAddress the token owner script the remainder goes back to (e.g. `toTokenAddress(address)`);
 *   may be omitted when nothing is left over
 * @param feeRate the fee rate for constructing transactions
 */
export async function constructPartialBurn(
    signer: Signer,
    utxoProvider: UtxoProvider,
    chainProvider: ChainProvider,
    minterAddr: string,
    inputTokenUtxos: CAT20Utxo[],
    burnAmount: bigint,
    receivers: PartialBurnReceiver[],
    tokenChangeAddress: string | undefined,
    feeRate: number,
    network?: SupportedNetwork,
): Promise<PartialBurnConstruction> {
    const pubkey = await signer.getPublicKey();
    const changeAddress = await signer.getAddress();
    partialBurnAmounts(
        inputTokenUtxos.map((utxo) => utxo.state.amount),
        burnAmount,
        receivers,
        tokenChangeAddress !== undefined,
    );

    let utxos = await utxoProvider.getUtxos(changeAddress);
    utxos = filterFeeUtxos(utxos).slice(0, TX_INPUT_COUNT_MAX);
    if (utxos.length === 0) {
        throw new Error('Insufficient satoshis input amount');
    }

    const tracableTokens = await CAT20Covenant.backtrace(
        inputTokenUtxos.map((utxo) => {
            return { ...utxo, minterAddr };
        }),
        chainProvider,
    );
    const inputTokens = tracableTokens.map((token) => token.token);

    const changeOwner = tokenChangeAddress;
    const { change } = partialBurnAmounts(
        inputTokens.map((token) => token.state.amount),
        burnAmount,
        receivers,
        changeOwner !== undefined,
    );
    for (const receiver of receivers) {
        inputTokens.forEach((token) => assertSpendableCat20Owner(receiver.address, token.lockingScriptHex));
    }
    if (changeOwner !== undefined) {
        inputTokens.forEach((token) => assertSpendableCat20Owner(changeOwner, token.lockingScriptHex));
    }

    const guard = createPartialBurnGuard(inputTokens, burnAmount, toTokenAddress(changeAddress));
    const outputTokens: (CAT20Covenant | undefined)[] = emptyOutputByteStrings().map(() => undefined);
    receivers.forEach((receiver, index) => {
        outputTokens[index] = new CAT20Covenant(
            minterAddr,
            { ownerAddr: receiver.address, amount: receiver.amount },
            network,
        );
    });
    const changeTokenOutputIndex = change > 0n ? receivers.length : -1;
    if (change > 0n) {
        outputTokens[changeTokenOutputIndex] = new CAT20Covenant(
            minterAddr,
            { ownerAddr: changeOwner!, amount: change },
            network,
        );
    }

    const guardPsbt = buildGuardTx(guard, utxos, changeAddress, feeRate, network);
    const burnPsbt = buildBurnTx(
        tracableTokens,
        guard,
        guardPsbt,
        changeAddress,
        pubkey,
        outputTokens,
        changeAddress,
        feeRate,
        network,
    );
    return {
        guardPsbt,
        burnPsbt,
        guard,
        outputTokens,
        changeTokenOutputIndex,
        tracableTokens,
        utxos,
        changeAddress,
        pubkey,
    };
}

/**
 * Partial burn in one wallet approval and two broadcasts: builds the chain with {@link constructPartialBurn},
 * signs both transactions in one `signPsbts`, and broadcasts the guard before the burn.
 * @returns the signed guard and burn transactions
 */
export async function partialBurn(
    signer: Signer,
    utxoProvider: UtxoProvider,
    chainProvider: ChainProvider,
    minterAddr: string,
    inputTokenUtxos: CAT20Utxo[],
    burnAmount: bigint,
    receivers: PartialBurnReceiver[],
    tokenChangeAddress: string | undefined,
    feeRate: number,
    network?: SupportedNetwork,
): Promise<{ guardTx: ExtPsbt; burnTx: ExtPsbt }> {
    const { guardPsbt, burnPsbt } = await constructPartialBurn(
        signer,
        utxoProvider,
        chainProvider,
        minterAddr,
        inputTokenUtxos,
        burnAmount,
        receivers,
        tokenChangeAddress,
        feeRate,
        network,
    );

    const [signedGuardPsbt, signedBurnPsbt] = await signer.signPsbts([
        {
            psbtHex: guardPsbt.toHex(),
            options: guardPsbt.psbtOptions(),
        },
        {
            psbtHex: burnPsbt.toHex(),
            options: burnPsbt.psbtOptions(),
        },
    ]);

    const guardTx = await guardPsbt.combine(Psbt.fromHex(signedGuardPsbt)).finalizeAllInputs();
    const burnTx = await burnPsbt.combine(Psbt.fromHex(signedBurnPsbt)).finalizeAllInputs();

    await chainProvider.broadcast(guardTx.extractTransaction().toHex());
    await chainProvider.broadcast(burnTx.extractTransaction().toHex());

    return { guardTx, burnTx };
}

function buildGuardTx(
    guard: CAT20GuardCovenant,
    feeUtxos: UTXO[],
    changeAddress: string,
    feeRate: number,
    network?: SupportedNetwork,
) {
    const guardTx = new ExtPsbt(network ? { network } : {})
        .spendUTXO(feeUtxos)
        .addCovenantOutput(guard, Postage.GUARD_POSTAGE)
        .change(changeAddress, feeRate)
        .seal();
    guard.bindToUtxo(guardTx.getStatefulCovenantUtxo(1));
    return guardTx;
}

/**
 * The burn transaction. Outputs: 0 the state root, then a token output per entry of `outputTokens`
 * (receivers, then the change), then the PRL change. Inputs: the spent token UTXOs, the guard, and the
 * guard transaction's PRL change (which carries the miner fee and makes the txid final before signing).
 */
function buildBurnTx(
    tracableTokens: TracedCAT20Token[],
    guard: CAT20GuardCovenant,
    guardPsbt: ExtPsbt,
    address: string,
    pubKey: string,
    outputTokens: (CAT20Covenant | undefined)[],
    changeAddress: string,
    feeRate: number,
    network?: SupportedNetwork,
) {
    const inputTokens = tracableTokens.map((token) => token.token);
    if (inputTokens.length + 2 > TX_INPUT_COUNT_MAX) {
        throw new Error(`Too many inputs that exceed the maximum input limit of ${TX_INPUT_COUNT_MAX}`);
    }

    const burnPsbt = new ExtPsbt(network ? { network } : {});

    if (outputTokens.every((outputToken) => outputToken === undefined)) {
        // Nothing is sent on (the whole input is burned): the state root output has to be added by hand,
        // the way `burn` does; otherwise the first token output adds it.
        burnPsbt.addOutput({
            script: burnPsbt.stateHashRootScript,
            value: BigInt(0),
        });
    }

    // add token outputs (the first one adds the state root output at index 0)
    for (const outputToken of outputTokens) {
        if (outputToken) {
            burnPsbt.addCovenantOutput(outputToken, Postage.TOKEN_POSTAGE);
        }
    }

    // add token inputs
    for (const inputToken of inputTokens) {
        burnPsbt.addCovenantInput(inputToken);
    }

    burnPsbt
        .addCovenantInput(guard, guard.selectedAlias)
        .spendUTXO([guardPsbt.getUtxo(2)])
        .change(changeAddress, feeRate);

    const guardInputIndex = inputTokens.length;

    const _isP2TR = isP2TR(changeAddress);
    // unlock tokens
    for (let i = 0; i < inputTokens.length; i++) {
        burnPsbt.updateCovenantInput(i, inputTokens[i], {
            invokeMethod: (contract: CAT20, curPsbt: ExtPsbt) => {
                const sig = curPsbt.getSig(i, { address: address, disableTweakSigner: _isP2TR ? false : true });
                contract.unlock(
                    {
                        userPubKeyPrefix: _isP2TR ? '' : pubKeyPrefix(pubKey),
                        userXOnlyPubKey: PubKey(catToXOnly(pubKey, _isP2TR)),
                        userSig: sig,
                        contractInputIndexVal: -1n,
                    },
                    guard.state,
                    BigInt(guardInputIndex),
                    getBackTraceInfo(
                        tracableTokens[i].trace.prevTxHex,
                        tracableTokens[i].trace.prevPrevTxHex,
                        tracableTokens[i].trace.prevTxInput,
                    ),
                );
            },
        });
    }

    const ftStateArray = fill<CAT20State, typeof TX_INPUT_COUNT_MAX>(
        { ownerAddr: toByteString(''), amount: 0n },
        TX_INPUT_COUNT_MAX,
    );
    inputTokens.forEach((value, index) => {
        if (value) {
            ftStateArray[index] = value.state;
        }
    });

    // unlock guard
    burnPsbt
        .updateCovenantInput(guardInputIndex, guard, {
            contractAlias: guard.selectedAlias,
            invokeMethod: (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, curPsbt: ExtPsbt) => {
                const tokenOwners = outputTokens.map((output) => output?.state!.ownerAddr || '');
                const tokenAmounts = outputTokens.map((output) => output?.state!.amount || 0n);
                const tokenScriptIndexArray = fill(-1n, STATE_OUTPUT_COUNT_MAX);
                outputTokens.forEach((value, index) => {
                    if (value) {
                        tokenScriptIndexArray[index] = 0n;
                    }
                });

                const outputSatoshisList = curPsbt.getOutputSatoshisList();
                const outputSatoshis = emptyOutputByteStrings().map((emtpyStr, i) => {
                    if (outputSatoshisList[i + 1]) {
                        return outputSatoshisList[i + 1];
                    } else {
                        return emtpyStr;
                    }
                }) as FixedArray<ByteString, typeof STATE_OUTPUT_COUNT_MAX>;

                unlockCAT20Guard(
                    contract,
                    tokenOwners.map((ownerAddr, oidx) => {
                        const output = curPsbt.txOutputs[oidx + 1];
                        return ownerAddr || (output ? uint8ArrayToHex(output.script) : '');
                    }) as unknown as FixedArray<ByteString, typeof STATE_OUTPUT_COUNT_MAX>,
                    tokenAmounts as unknown as FixedArray<Int32, typeof STATE_OUTPUT_COUNT_MAX>,
                    tokenScriptIndexArray,
                    outputSatoshis,
                    ftStateArray,
                    BigInt(curPsbt.txOutputs.length - 1),
                    {
                        userPubKeyPrefix: _isP2TR ? '' : pubKeyPrefix(pubKey),
                        userXOnlyPubKey: PubKey(catToXOnly(pubKey, _isP2TR)),
                        userSig: curPsbt.getSig(guardInputIndex, {
                            address,
                            disableTweakSigner: _isP2TR ? false : true,
                        }),
                        contractInputIndexVal: -1n,
                    },
                );
            },
        })
        .seal();
    return burnPsbt;
}
