import {
    ByteString,
    ChainProvider,
    fill,
    getBackTraceInfo,
    Int32,
    markSpent,
    Signer,
    STATE_OUTPUT_COUNT_MAX,
    toByteString,
    TX_INPUT_COUNT_MAX,
    UTXO,
    UtxoProvider,
    PubKey,
    FixedArray,
    ExtPsbt,
    SupportedNetwork,
    StatefulCovenant,
    StructObject,
} from '@scrypt-inc/scrypt-ts-btc';
import { Psbt } from '@scrypt-inc/bitcoinjs-lib';
import {
    CAT20Utxo,
    Postage,
    addressToLocking,
    catToXOnly,
    emptyOutputByteStrings,
    filterFeeUtxos,
    isP2TR,
    pubKeyPrefix,
    toTokenAddress,
    uint8ArrayToHex,
} from '../../../lib/index.js';
import { CAT20Covenant, CAT20GuardCovenant, TracedCAT20Token, unlockCAT20Guard } from '../../../covenants/index.js';
import { CAT20, CAT20Guard1TokenType, CAT20Guard2TokenTypes, CAT20State } from '../../../contracts/index.js';

/**
 * Send CAT20 tokens to the list of recipients.
 * @param signer a signer, such as {@link DefaultSigner} or {@link UnisatSigner}
 * @param utxoProvider a  {@link UtxoProvider}
 * @param chainProvider a  {@link ChainProvider}
 * @param minterAddr the minter address of the CAT20 token
 * @param inputTokenUtxos CAT20 token utxos to be sent
 * @param receivers the recipient's address and token amount
 * @param tokenChangeAddress the address to receive change CAT20 tokens
 * @param feeRate the fee rate for constructing transactions
 * @returns the guard transaction, the send transaction and the CAT20 token outputs
 */
export async function singleSend(
    signer: Signer,
    utxoProvider: UtxoProvider,
    chainProvider: ChainProvider,
    minterAddr: string,
    inputTokenUtxos: CAT20Utxo[],
    receivers: Array<{
        address: ByteString;
        amount: Int32;
    }>,
    tokenChangeAddress: ByteString,
    feeRate: number,
): Promise<{
    guardTx: ExtPsbt;
    sendTx: ExtPsbt;
    sendTxId: string;
    guardTxId: string;
    newFTUtxos: CAT20Utxo[];
    changeTokenOutputIndex: number;
}> {
    const { guardPsbt, sendPsbt, outputTokens, changeTokenOutputIndex } = await constructSingleSend(
        signer,
        utxoProvider,
        chainProvider,
        minterAddr,
        inputTokenUtxos,
        receivers,
        tokenChangeAddress,
        feeRate,
    );

    // sign the psbts
    const [signedGuardPsbt, signedSendPsbt] = await signer.signPsbts([
        {
            psbtHex: guardPsbt.toHex(),
            options: guardPsbt.psbtOptions(),
        },
        {
            psbtHex: sendPsbt.toHex(),
            options: sendPsbt.psbtOptions(),
        },
    ]);

    // combine and finalize the psbts
    const guardTxPsbt = await guardPsbt.combine(Psbt.fromHex(signedGuardPsbt)).finalizeAllInputs();
    const sendTxPsbt = await sendPsbt.combine(Psbt.fromHex(signedSendPsbt)).finalizeAllInputs();
    const guardTx = guardTxPsbt.extractTransaction();
    const sendTx = sendTxPsbt.extractTransaction();
    // broadcast the transactions
    await chainProvider.broadcast(guardTx.toHex());
    markSpent(utxoProvider, guardTx);
    await chainProvider.broadcast(sendTx.toHex());
    markSpent(utxoProvider, sendTx);

    const newFTUtxos: CAT20Utxo[] = outputTokens
        .filter((outputToken) => typeof outputToken !== 'undefined')
        .map((covenant, index) => ({
            ...sendTxPsbt.getStatefulCovenantUtxo(index + 1),
            state: covenant.state,
        }));

    const newFeeUtxo = sendPsbt.getChangeUTXO();

    utxoProvider.addNewUTXO(newFeeUtxo);

    return {
        sendTxId: sendTx.getId(),
        guardTxId: guardTx.getId(),
        guardTx: guardTxPsbt,
        sendTx: sendPsbt,
        newFTUtxos,
        changeTokenOutputIndex,
    };
}

export interface SingleSendConstruction {
    guardPsbt: ExtPsbt;
    sendPsbt: ExtPsbt;
    outputTokens: (CAT20Covenant | undefined)[];
    changeTokenOutputIndex: number;
    tracableTokens: TracedCAT20Token[];
    utxos: UTXO[];
    changeAddress: string;
    pubkey: string;
}

export async function constructSingleSend(
    signer: Signer,
    utxoProvider: UtxoProvider,
    chainProvider: ChainProvider,
    minterAddr: string,
    inputTokenUtxos: CAT20Utxo[],
    receivers: Array<{
        address: ByteString;
        amount: Int32;
    }>,
    tokenChangeAddress: ByteString,
    feeRate: number,
    network?: SupportedNetwork,
    // non-token outputs placed at outputs 1..n before the token outputs (e.g. an op contract)
    leadingOutputs: { covenant: StatefulCovenant<StructObject>; satoshis: number }[] = [],
    // plain outputs placed after the token receiver/change outputs
    postReceiverOutputs: { script: Uint8Array; value: bigint }[] = [],
): Promise<SingleSendConstruction> {
    const pubkey = await signer.getPublicKey();
    const changeAddress = await signer.getAddress();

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

    const { guard, outputTokens, changeTokenOutputIndex } = CAT20Covenant.createTransferGuard(
        inputTokens.map((token, i) => ({
            token,
            inputIndex: i,
        })),
        receivers.map((receiver, index) => ({
            ...receiver,
            outputIndex: leadingOutputs.length + index + 1,
        })),
        {
            address: tokenChangeAddress,
        },
        toTokenAddress(changeAddress),
    );

    const guardPsbt = buildGuardTx(guard, utxos, changeAddress, feeRate, network);

    const sendPsbt = buildSendTx(
        tracableTokens,
        guard,
        guardPsbt,
        changeAddress,
        pubkey,
        outputTokens,
        changeAddress,
        feeRate,
        network,
        leadingOutputs,
        postReceiverOutputs,
    );

    return {
        guardPsbt,
        sendPsbt,
        outputTokens,
        changeTokenOutputIndex,
        tracableTokens,
        utxos,
        changeAddress,
        pubkey,
    };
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

function buildSendTx(
    tracableTokens: TracedCAT20Token[],
    guard: CAT20GuardCovenant,
    guardPsbt: ExtPsbt,
    address: string,
    pubKey: string,
    outputTokens: (CAT20Covenant | undefined)[],
    changeAddress: string,
    feeRate: number,
    network?: SupportedNetwork,
    leadingOutputs: { covenant: StatefulCovenant<StructObject>; satoshis: number }[] = [],
    postReceiverOutputs: { script: Uint8Array; value: bigint }[] = [],
) {
    const inputTokens = tracableTokens.map((token) => token.token);

    if (inputTokens.length + 2 > TX_INPUT_COUNT_MAX) {
        throw new Error(`Too many inputs that exceed the maximum input limit of ${TX_INPUT_COUNT_MAX}`);
    }

    const sendPsbt = new ExtPsbt(network ? { network } : {});

    for (const { covenant, satoshis } of leadingOutputs) {
        sendPsbt.addCovenantOutput(covenant, satoshis);
    }

    // add token outputs
    for (const outputToken of outputTokens) {
        if (outputToken) {
            sendPsbt.addCovenantOutput(outputToken, Postage.TOKEN_POSTAGE);
        }
    }

    for (const output of postReceiverOutputs) {
        sendPsbt.addOutput(output);
    }

    // add token inputs
    for (const inputToken of inputTokens) {
        sendPsbt.addCovenantInput(inputToken);
    }

    sendPsbt
        .addCovenantInput(guard, guard.selectedAlias)
        .spendUTXO([guardPsbt.getUtxo(2)])
        .change(changeAddress, feeRate);

    const guardInputIndex = inputTokens.length;
    const _isP2TR = isP2TR(changeAddress);
    // unlock tokens
    for (let i = 0; i < inputTokens.length; i++) {
        sendPsbt.updateCovenantInput(i, inputTokens[i], {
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
    sendPsbt.updateCovenantInput(guardInputIndex, guard, {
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

            const ownerAddrOrScripts = tokenOwners.map((ownerAddr, oidx) => {
                const output = curPsbt.txOutputs[oidx + 1];
                return (
                    ownerAddr ||
                    (output ? uint8ArrayToHex(output.script) : sendPsbt.isSealed ? '' : addressToLocking(changeAddress))
                );
            }) as unknown as FixedArray<ByteString, typeof STATE_OUTPUT_COUNT_MAX>;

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
                ownerAddrOrScripts,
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
    });
    sendPsbt.seal();
    return sendPsbt;
}
