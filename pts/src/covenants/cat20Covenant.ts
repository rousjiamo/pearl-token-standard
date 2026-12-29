import {
    ByteString,
    ChainProvider,
    fill,
    FixedArray,
    Int32,
    STATE_OUTPUT_COUNT_MAX,
    StatefulCovenant,
    StateHashes,
    SupportedNetwork,
    TX_INPUT_COUNT_MAX,
} from '@scrypt-inc/scrypt-ts-btc';
import { Transaction } from '@scrypt-inc/bitcoinjs-lib';
import { addrToP2trLockingScript, assertSpendableCat20Owner, emptyOutputByteStrings, getTxId, CAT20Utxo, MAX_TOTAL_SUPPLY } from '../lib/index.js';
import { CAT20, CAT20State} from '../contracts/index.js';
import { CAT20GuardCovenant } from './cat20GuardCovenant.js';

interface TraceableCat20Utxo extends CAT20Utxo {
    minterAddr: string;
}

export type InputTrace = {
    prevTxHex: string;
    prevTxInput: number;
    prevTxState: StateHashes;
    prevPrevTxHex: string;
};

export type TracedCAT20Token = {
    token: CAT20Covenant;
    trace: InputTrace;
};

export class CAT20Covenant extends StatefulCovenant<CAT20State> {
    constructor(readonly minterAddr: string, state?: CAT20State, network?: SupportedNetwork) {
        const ft = new CAT20(addrToP2trLockingScript(minterAddr), new CAT20GuardCovenant().lockingScriptHex);
        super(
            state,
            [
                {
                    contract: ft,
                },
            ],
            {
                network,
            },
        );
    }

    get minterScriptHex(): string {
        return addrToP2trLockingScript(this.minterAddr);
    }

    static createTransferGuard(
        inputInfos: {
            token: CAT20Covenant;
            inputIndex: number;
        }[],
        receivers: {
            address: ByteString;
            amount: Int32;
            outputIndex: number;
        }[],
        changeInfo: {
            address: ByteString;
        } | undefined,
        deployerAddr: ByteString,
    ): {
        guard: CAT20GuardCovenant;
        outputTokens: FixedArray<CAT20Covenant | undefined, typeof STATE_OUTPUT_COUNT_MAX>;
        changeTokenOutputIndex: number;
    } {
        if (inputInfos.length === 0) {
            throw new Error('No spent tokens');
        }

        if (inputInfos.length > TX_INPUT_COUNT_MAX - 1) {
            throw new Error(`Too many token inputs that exceed the maximum limit of ${TX_INPUT_COUNT_MAX}`);
        }

        receivers.forEach((receiver) =>
            inputInfos.forEach((info) => assertSpendableCat20Owner(receiver.address, info.token.lockingScriptHex)),
        );
        if (changeInfo) inputInfos.forEach((info) => assertSpendableCat20Owner(changeInfo.address, info.token.lockingScriptHex));

        const totalTokenInputAmount = inputInfos.reduce((acc, info) => {
            if (!info.token.state) {
                throw new Error('Token state is missing');
            }
            return acc + info.token.state.amount;
        }, 0n);

        if (totalTokenInputAmount > MAX_TOTAL_SUPPLY) {
            throw new Error('int32 out of range');
        }

        const totalTokenOutputAmount = receivers.reduce((acc, receiver) => acc + receiver.amount, 0n);

        if (totalTokenInputAmount < totalTokenOutputAmount) {
            throw new Error('Insufficient token input amount');
        }

        if (totalTokenInputAmount > totalTokenOutputAmount && !changeInfo) {
            throw new Error('Unbalanced token output amount, change address is missing');
        }

        const changeTokenAmount = totalTokenInputAmount - totalTokenOutputAmount;
        let changeTokenOutputIndex = -1;
        if (changeTokenAmount > 0) {
            // right after the last receiver (receivers may start after leading non-token outputs)
            changeTokenOutputIndex = receivers.reduce((m, r) => Math.max(m, r.outputIndex), 0) + 1;
        }

        const minterAddr = inputInfos[0].token.minterAddr;
        const guardState = CAT20GuardCovenant.createEmptyState(deployerAddr);
        guardState.tokenScripts[0] = inputInfos[0].token.lockingScriptHex;
        const guard = new CAT20GuardCovenant(guardState);
        const outputTokens = emptyOutputByteStrings().map((_, index) => {
            const receiver = receivers.find((r) => r.outputIndex === index + 1);
            if (receiver) {
                if (receiver.amount <= 0) {
                    throw new Error(`Invalid token amount ${receiver.amount} for output ${index + 1}`);
                }
                return new CAT20Covenant(minterAddr, { amount: receiver.amount, ownerAddr: receiver.address });
            } else if (changeTokenAmount > 0 && index + 1 === changeTokenOutputIndex) {
                return new CAT20Covenant(minterAddr, { amount: changeTokenAmount, ownerAddr: changeInfo.address });
            } else {
                return undefined;
            }
        }) as FixedArray<CAT20Covenant | undefined, typeof STATE_OUTPUT_COUNT_MAX>;

        return {
            guard,
            outputTokens,
            changeTokenOutputIndex,
        };
    }

    static createBurnGuard(
        inputInfos: {
            token: CAT20Covenant;
            inputIndex: number;
        }[],
        // who authorizes spending the guard
        deployerAddr: ByteString,
    ): {
        guard: CAT20GuardCovenant;
        outputTokens: FixedArray<CAT20Covenant | undefined, typeof STATE_OUTPUT_COUNT_MAX>;
        changeOutputIndex?: number;
    } {
        if (inputInfos.length === 0) {
            throw new Error('No spent tokens');
        }
        if (inputInfos.length > TX_INPUT_COUNT_MAX - 1) {
            throw new Error(`Too many token inputs that exceed the maximum limit of ${TX_INPUT_COUNT_MAX}`);
        }
        const guardState = CAT20GuardCovenant.createEmptyState(deployerAddr);
        guardState.tokenScripts[0] = inputInfos[0].token.lockingScriptHex;
        for (let index = 0; index < inputInfos.length; index++) {
            guardState.tokenScriptIndexes[index] = 0n;
            guardState.inputStateHashes[index] = CAT20.stateHash(inputInfos[index].token.state);
        }
        guardState.tokenAmounts[0] = inputInfos.reduce((p, c) => p + c.token.state.amount, 0n);
        // bake the full burn into the state BEFORE construction: guard leaf
        // selection (any burn -> guard2) must see it here, not after
        guardState.tokenBurnAmounts[0] = guardState.tokenAmounts[0];
        const guard = new CAT20GuardCovenant(guardState);
        const outputTokens = fill(undefined, STATE_OUTPUT_COUNT_MAX);
        return {
            guard,
            outputTokens,
        };
    }

    static async backtrace(
        ftUtxos: TraceableCat20Utxo[],
        chainProvider: ChainProvider,
    ): Promise<TracedCAT20Token[]> {
        const result: TracedCAT20Token[] = [];

        const txCache = new Map<string, string>();
        const getRawTx = async (txId: string) => {
            let rawTxHex = txCache.get(txId);
            if (!rawTxHex) {
                rawTxHex = await chainProvider.getRawTransaction(txId);
                txCache.set(txId, rawTxHex);
            }
            return rawTxHex;
        };

        for (const ftUtxo of ftUtxos) {
            const token = new CAT20Covenant(ftUtxo.minterAddr, ftUtxo.state).bindToUtxo(ftUtxo);
            if (ftUtxo.script !== token.lockingScriptHex) {
                throw new Error(
                    `Token utxo ${JSON.stringify(ftUtxo)} does not match the token minter address ${
                        ftUtxo.minterAddr
                    }`,
                );
            }

            const tokenTxId = ftUtxo.txId;

            const tokenTxHex = await getRawTx(tokenTxId);
            const tokenTx = Transaction.fromHex(tokenTxHex);

            let tokenPrevTxHex = undefined;
            let tokenTxInputIndex = undefined;
            for (let idx = 0; idx < tokenTx.ins.length; idx++) {
                const input = tokenTx.ins[idx];
                const prevTxId = getTxId(input);
                const prevTxHex = await getRawTx(prevTxId);
                const prevTx = Transaction.fromHex(prevTxHex);
                const out = prevTx.outs[input.index];
                const outScript = Buffer.from(out.script).toString('hex');
                if (outScript === ftUtxo.script || outScript === token.minterScriptHex) {
                    tokenPrevTxHex = prevTxHex;
                    tokenTxInputIndex = idx;
                    break;
                }
            }

            if (!tokenPrevTxHex || tokenTxInputIndex === undefined) {
                throw new Error(`Token utxo ${JSON.stringify(ftUtxo)} can not be backtraced`);
            }

            result.push({
                token,
                trace: {
                    prevTxHex: tokenTxHex,
                    prevTxState: ftUtxo.txoStateHashes,
                    prevTxInput: tokenTxInputIndex,
                    prevPrevTxHex: tokenPrevTxHex,
                },
            });
        }

        return result;
    }
}
