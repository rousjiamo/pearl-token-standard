import { createHash, randomUUID } from 'crypto';
import { performance } from 'perf_hooks';
import { Psbt, Transaction } from '@scrypt-inc/bitcoinjs-lib';
import {
    ByteString,
    ChainProvider,
    ExtPsbt,
    Int32,
    markSpent,
    Signer,
    SupportedNetwork,
    UTXO,
    UtxoProvider,
} from '@scrypt-inc/scrypt-ts-btc';
import { CAT20Covenant } from '../../../covenants/index.js';
import { CAT20Utxo } from '../../../lib/index.js';
import { constructSingleSend } from './singleSend.js';
import { PendingInputLeaseRecord, PendingInputLeaseRegistry } from './pendingInputLease.js';

export type SequentialSingleSendState =
    | 'PREPARED'
    | 'GUARD_FINALIZED'
    | 'GUARD_BROADCAST'
    | 'GUARD_BROADCAST_UNKNOWN'
    | 'GUARD_CONFIRMED'
    | 'SEND_FINALIZED'
    | 'SEND_BROADCAST'
    | 'SEND_BROADCAST_UNKNOWN'
    | 'DONE'
    | 'ABORT';

export type SingleSendLeg = 'guard' | 'send';
export type SingleSendEventName = SequentialSingleSendState | 'GUARD_APPROVAL' | 'SEND_APPROVAL' | 'FRESH_VERIFIED';

export interface SingleSendEvent {
    seq: number;
    event: SingleSendEventName;
    operationId: string;
    leg: SingleSendLeg | null;
    monotonicMs: number;
}

export interface SingleSendSignRequest {
    psbtHex: string;
    options: ReturnType<ExtPsbt['psbtOptions']>;
}

export interface SingleSendBacktraceSnapshot {
    prevTxHex: string;
    prevTxInput: number;
    prevTxState: readonly string[];
    prevPrevTxHex: string;
}

export interface SingleSendTokenInputSnapshot {
    txId: string;
    outputIndex: number;
    script: string;
    satoshis: number;
    txHashPreimage: string;
    txoStateHashes: readonly string[];
    state: CAT20Utxo['state'];
    backtrace: SingleSendBacktraceSnapshot;
}

export interface SingleSendOutputSnapshot {
    txId: string;
    outputIndex: number;
    script: string;
    satoshis: number;
    txHashPreimage?: string;
    txoStateHashes?: readonly string[];
}

export interface SingleSendInputSnapshot {
    tokenInputs: readonly SingleSendTokenInputSnapshot[];
    feeInputs: readonly UTXO[];
    guardCovenantOutput: SingleSendOutputSnapshot;
    guardFeeChangeOutput: SingleSendOutputSnapshot;
}

export interface SingleSendConstructionSummary {
    network: SupportedNetwork;
    minterAddr: string;
    feeRate: number;
    tokenChangeAddress: ByteString;
    feeChangeAddress: string;
    receivers: ReadonlyArray<{ address: ByteString; amount: Int32 }>;
    changeTokenOutputIndex: number;
    guardUnsignedTxHex: string;
    sendUnsignedTxHex: string;
    inputDigest: string;
}

export interface PreparedSingleSend {
    readonly kind: 'ft-single-send-v1';
    readonly operationId: string;
    readonly network: SupportedNetwork;
    readonly guardRequest: SingleSendSignRequest;
    readonly sendRequest: SingleSendSignRequest;
    readonly guardRequestDigest: string;
    readonly sendRequestDigest: string;
    readonly requestDigests: { guard: string; send: string };
    readonly constructionDigest: string;
    readonly constructionSummary: SingleSendConstructionSummary;
    readonly inputSnapshot: SingleSendInputSnapshot;
    readonly guardTxId: string;
    readonly sendTxId: string;
    readonly guardPsbt: ExtPsbt;
    readonly sendPsbt: ExtPsbt;
    readonly originalGuardPsbt: ExtPsbt;
    readonly originalSendPsbt: ExtPsbt;
    readonly outputTokens: readonly (CAT20Covenant | undefined)[];
    readonly changeTokenOutputIndex: number;
    readonly lease: Omit<PendingInputLeaseRecord, 'prepared'>;
}

export interface PrepareSingleSendOptions {
    operationId?: string;
    network: SupportedNetwork;
    leaseRegistry: PendingInputLeaseRegistry;
    onEvent?: (event: SingleSendEvent) => void;
}

export interface SingleSendFreshTokenInput {
    outpoint: string;
    unspent: boolean;
    script: string;
    satoshis: number;
    ownerAddr: ByteString;
    amount: Int32;
    backtraceDigest: string;
}

export interface SingleSendFreshOutput {
    outpoint: string;
    unspent: boolean;
    script: string;
    satoshis: number;
}

export interface SingleSendFreshGuardSpend {
    outpoint: string;
    spentByTxId: string;
}

export interface SingleSendFreshVerificationRequest {
    operationId: string;
    network: SupportedNetwork;
    confirmations: number;
    constructionSummary: SingleSendConstructionSummary;
    constructionDigest: string;
    inputSnapshot: SingleSendInputSnapshot;
    guardFinalRawHex: string;
    guardTxId: string;
    sendUnsignedTxHex: string;
}

/**
 * Evidence must come from the wallet's pinned/native data plane. constructionDigest commits
 * genesis/minter, network, receivers, fee rate, change and ordering; each backtraceDigest must
 * be independently recomputed from fresh predecessor transactions.
 */
export interface SingleSendFreshEvidence {
    network: SupportedNetwork;
    constructionDigest: string;
    tokenInputs: SingleSendFreshTokenInput[];
    guardCovenantOutput: SingleSendFreshOutput;
    guardFeeChangeOutput: SingleSendFreshOutput;
    guardFeeInputs: SingleSendFreshGuardSpend[];
    guardInputOutpoints: string[];
    guardFinalRawHex: string;
    sendUnsignedTxHex: string;
}

export interface SingleSendFreshVerifier {
    verify(request: SingleSendFreshVerificationRequest): Promise<SingleSendFreshEvidence>;
}

export interface FinalizedSingleSendLeg {
    raw: string;
    txid: string;
    psbt: ExtPsbt;
}

export interface FinalizedSingleSendSend extends FinalizedSingleSendLeg {
    newFTUtxos: CAT20Utxo[];
    changeTokenOutputIndex: number;
    newFeeUtxo: ReturnType<ExtPsbt['getUtxo']> | null;
}

export interface SingleSendBroadcastEvidence {
    raw: string;
    broadcastRaw: string;
    txid: string;
}

export interface SingleSendConfirmationEvidence extends SingleSendBroadcastEvidence {
    confirmations: number;
}

export interface SingleSendResult {
    guardTx: ExtPsbt;
    sendTx: ExtPsbt;
    sendTxId: string;
    guardTxId: string;
    newFTUtxos: CAT20Utxo[];
    changeTokenOutputIndex: number;
    guard: SingleSendConfirmationEvidence;
    send: SingleSendBroadcastEvidence;
}

interface CompletionJournalEvidence extends Omit<SingleSendResult, 'guardTx' | 'sendTx'> {
    guardTxHex: string;
    sendTxHex: string;
}

export type BroadcastErrorDisposition = 'user-rejected' | 'node-rejected' | 'unknown';

export interface SingleSendBroadcastOptions {
    onError?: (error: unknown) => BroadcastErrorDisposition;
}

export interface SingleSendAbortOptions {
    userConfirmed: boolean;
    journal?: (evidence: {
        operationId: string;
        leg: SingleSendLeg;
        raw?: string;
        signedGuardHex?: string;
    }) => Promise<void>;
    verifyNotAccepted?: (evidence: {
        operationId: string;
        network: SupportedNetwork;
        txid: string;
        raw: string;
    }) => Promise<boolean>;
}

interface FinalLegEvidence {
    readonly raw: string;
    readonly txid: string;
    readonly psbtHex: string;
}

interface MutableLeg {
    signPending: boolean;
    signed: boolean;
    signedHex?: string;
    combineConsumed: boolean;
    final?: FinalizedSingleSendLeg;
    evidence?: FinalLegEvidence;
    broadcastRaw?: string;
    broadcastInFlight: boolean;
    nodeRejected: boolean;
}

interface AsyncFlight {
    operation: string;
}

interface MutableSingleSend {
    state: SequentialSingleSendState;
    seq: number;
    asyncFlight?: AsyncFlight;
    registry: PendingInputLeaseRegistry;
    signer: Signer;
    utxoProvider: UtxoProvider;
    chainProvider: ChainProvider;
    onEvent?: (event: SingleSendEvent) => void;
    guard: MutableLeg;
    send: MutableLeg;
    guardConfirmations: number;
    guardAccepted: boolean;
    guardMarkedSpent: boolean;
    sendAuthorized: boolean;
    newFTUtxos?: CAT20Utxo[];
    newFeeUtxo?: ReturnType<ExtPsbt['getUtxo']> | null;
    completionInFlight: boolean;
    completionJournal?: CompletionJournalEvidence;
    journalCompleted: boolean;
}

const preparedContexts = new WeakSet<object>();
const mutableContexts = new WeakMap<PreparedSingleSend, MutableSingleSend>();
const prepareFlights = new WeakMap<PendingInputLeaseRegistry, Map<string, Promise<PreparedSingleSend>>>();

function newLeg(): MutableLeg {
    return {
        signPending: false,
        signed: false,
        combineConsumed: false,
        broadcastInFlight: false,
        nodeRejected: false,
    };
}

function error(code: string, message: string, cause?: unknown): Error {
    const result = new Error(`${code}: ${message}`) as Error & { code: string; cause?: unknown };
    result.code = code;
    result.cause = cause;
    return result;
}

function canonical(value: unknown): string {
    if (typeof value === 'bigint') {
        return `bigint:${value.toString()}`;
    }
    if (typeof value === 'undefined') {
        return 'undefined';
    }
    if (value === null || typeof value === 'number' || typeof value === 'string' || typeof value === 'boolean') {
        return JSON.stringify(value);
    }
    if (value instanceof Uint8Array) {
        return `bytes:${Buffer.from(value).toString('hex')}`;
    }
    if (Array.isArray(value)) {
        return `[${value.map(canonical).join(',')}]`;
    }
    if (typeof value === 'object') {
        const record = value as Record<string, unknown>;
        return `{${Object.keys(record)
            .sort()
            .map((key) => `${JSON.stringify(key)}:${canonical(record[key])}`)
            .join(',')}}`;
    }
    throw error('INVALID_DIGEST_VALUE', `unsupported ${typeof value}`);
}

function digest(value: unknown): string {
    return createHash('sha256').update(canonical(value)).digest('hex');
}

export function singleSendRequestDigest(request: SingleSendSignRequest): string {
    return digest({ psbtHex: request.psbtHex, options: request.options });
}

export function singleSendConstructionDigest(summary: SingleSendConstructionSummary): string {
    return digest(summary);
}

export function singleSendBacktraceDigest(backtrace: SingleSendBacktraceSnapshot): string {
    return digest(backtrace);
}

function deepFreeze<T>(value: T): T {
    if (value && typeof value === 'object' && !Object.isFrozen(value)) {
        Object.freeze(value);
        for (const child of Object.values(value as Record<string, unknown>)) {
            deepFreeze(child);
        }
    }
    return value;
}

export function singleSendOutpoint(utxo: Pick<UTXO, 'txId' | 'outputIndex'>): string {
    if (!/^[0-9a-fA-F]{64}$/.test(utxo.txId) || !Number.isInteger(utxo.outputIndex) || utxo.outputIndex < 0) {
        throw error('INVALID_OUTPOINT', `${utxo.txId}:${utxo.outputIndex}`);
    }
    return `${utxo.txId.toLowerCase()}:${utxo.outputIndex}`;
}

function unsignedHex(psbt: ExtPsbt): string {
    return Buffer.from(psbt.unsignedTx.toBuffer(undefined, 0, false)).toString('hex');
}

function cloneUtxo<T extends UTXO>(utxo: T): T {
    return { ...utxo };
}

function outputSnapshot(utxo: ReturnType<ExtPsbt['getUtxo']>): SingleSendOutputSnapshot {
    return {
        txId: utxo.txId,
        outputIndex: utxo.outputIndex,
        script: utxo.script,
        satoshis: utxo.satoshis,
        txHashPreimage: utxo.txHashPreimage,
        txoStateHashes: [...utxo.txoStateHashes],
    };
}

function context(prepared: PreparedSingleSend): MutableSingleSend {
    if (!preparedContexts.has(prepared)) {
        throw error('INVALID_PREPARED', 'the prepared context was not created by this SDK');
    }
    const mutable = mutableContexts.get(prepared);
    if (!mutable) {
        throw error('INVALID_PREPARED', 'the prepared context has no local state');
    }
    return mutable;
}

function emit(prepared: PreparedSingleSend, event: SingleSendEventName, leg: SingleSendLeg | null): void {
    const mutable = context(prepared);
    mutable.seq += 1;
    mutable.onEvent?.({
        seq: mutable.seq,
        event,
        operationId: prepared.operationId,
        leg,
        monotonicMs: performance.now(),
    });
}

function transition(prepared: PreparedSingleSend, state: SequentialSingleSendState, leg: SingleSendLeg | null): void {
    context(prepared).state = state;
    emit(prepared, state, leg);
}

function abort(prepared: PreparedSingleSend): void {
    if (context(prepared).state !== 'ABORT') {
        transition(prepared, 'ABORT', null);
    }
}

export function getSequentialSingleSendState(prepared: PreparedSingleSend): SequentialSingleSendState {
    return context(prepared).state;
}

function assertState(prepared: PreparedSingleSend, ...states: SequentialSingleSendState[]): MutableSingleSend {
    const mutable = context(prepared);
    if (!states.includes(mutable.state)) {
        throw error('INVALID_STATE', `${prepared.operationId} is ${mutable.state}; expected ${states.join(' or ')}`);
    }
    return mutable;
}

function assertLease(prepared: PreparedSingleSend): void {
    const mutable = context(prepared);
    const record = mutable.registry.get(prepared.operationId);
    if (
        !record ||
        record.prepared !== prepared ||
        record.network !== prepared.network ||
        record.constructionDigest !== prepared.constructionDigest
    ) {
        throw error('INPUT_LEASE_CONFLICT', 'the prepared operation does not own its registered lease');
    }
    const expected = [...prepared.lease.inputOutpoints];
    const actual = [...record.inputOutpoints];
    if (canonical(expected) !== canonical(actual)) {
        throw error('INPUT_LEASE_CONFLICT', 'the registered lease does not match the prepared inputs');
    }
}

function assertNoAsyncOperation(mutable: MutableSingleSend): void {
    if (mutable.asyncFlight) {
        throw error(
            'ASYNC_OPERATION_IN_FLIGHT',
            `${mutable.asyncFlight.operation} is still pending; abort and conflicting transitions are forbidden`,
        );
    }
}

function beginAsyncOperation(
    prepared: PreparedSingleSend,
    operation: string,
    ...states: SequentialSingleSendState[]
): { mutable: MutableSingleSend; flight: AsyncFlight } {
    const mutable = context(prepared);
    assertNoAsyncOperation(mutable);
    assertState(prepared, ...states);
    assertLease(prepared);
    const flight = { operation };
    mutable.asyncFlight = flight;
    return { mutable, flight };
}

function assertAsyncContinuation(
    prepared: PreparedSingleSend,
    flight: AsyncFlight,
    ...states: SequentialSingleSendState[]
): MutableSingleSend {
    const mutable = context(prepared);
    if (mutable.asyncFlight !== flight) {
        throw error('ASYNC_OPERATION_IN_FLIGHT', `${flight.operation} no longer owns the async transition`);
    }
    assertState(prepared, ...states);
    assertLease(prepared);
    return mutable;
}

function endAsyncOperation(prepared: PreparedSingleSend, flight: AsyncFlight): void {
    const mutable = context(prepared);
    if (mutable.asyncFlight === flight) {
        mutable.asyncFlight = undefined;
    }
}

async function recheckGuardConfirmation(
    prepared: PreparedSingleSend,
    flight: AsyncFlight,
    ...states: SequentialSingleSendState[]
): Promise<number> {
    const before = assertAsyncContinuation(prepared, flight, ...states);
    let confirmations: number;
    try {
        confirmations = await before.chainProvider.getConfirmations(prepared.guardTxId);
    } catch (caught) {
        assertAsyncContinuation(prepared, flight, ...states);
        abort(prepared);
        throw error('CONFIRMATION_QUERY_FAILED', 'pinned guard confirmation query failed', caught);
    }
    const mutable = assertAsyncContinuation(prepared, flight, ...states);
    if (!Number.isInteger(confirmations) || confirmations < 1) {
        mutable.guardConfirmations = Number.isInteger(confirmations) ? confirmations : 0;
        abort(prepared);
        throw error('GUARD_NOT_CONFIRMED', 'guard confirmation fell below one; send transition is revoked');
    }
    mutable.guardConfirmations = confirmations;
    return confirmations;
}

async function recheckGuardConfirmationAfterSendAcceptance(
    prepared: PreparedSingleSend,
    flight: AsyncFlight,
    expectedState: 'SEND_FINALIZED' | 'SEND_BROADCAST',
): Promise<number> {
    const before = assertAsyncContinuation(prepared, flight, expectedState);
    let confirmations: number;
    try {
        confirmations = await before.chainProvider.getConfirmations(prepared.guardTxId);
    } catch (caught) {
        assertAsyncContinuation(prepared, flight, expectedState);
        transition(prepared, 'SEND_BROADCAST_UNKNOWN', 'send');
        throw error('CONFIRMATION_QUERY_FAILED', 'accepted send lost the pinned guard confirmation query', caught);
    }
    const mutable = assertAsyncContinuation(prepared, flight, expectedState);
    if (!Number.isInteger(confirmations) || confirmations < 1) {
        mutable.guardConfirmations = Number.isInteger(confirmations) ? confirmations : 0;
        transition(prepared, 'SEND_BROADCAST_UNKNOWN', 'send');
        throw error('GUARD_NOT_CONFIRMED', 'accepted send requires UNKNOWN recovery after guard reorganization');
    }
    mutable.guardConfirmations = confirmations;
    return confirmations;
}

export function prepareSingleSend(
    signer: Signer,
    utxoProvider: UtxoProvider,
    chainProvider: ChainProvider,
    minterAddr: string,
    inputTokenUtxos: CAT20Utxo[],
    receivers: Array<{ address: ByteString; amount: Int32 }>,
    tokenChangeAddress: ByteString,
    feeRate: number,
    options: PrepareSingleSendOptions,
): Promise<PreparedSingleSend> {
    const frozenInputTokenUtxos: CAT20Utxo[] = deepFreeze(
        inputTokenUtxos.map((utxo) => ({
            ...utxo,
            txoStateHashes: [...utxo.txoStateHashes] as CAT20Utxo['txoStateHashes'],
            state: { ...utxo.state },
        })),
    );
    const frozenReceivers = deepFreeze(receivers.map((receiver) => ({ ...receiver })));
    const frozenOptions = Object.freeze({
        operationId: options.operationId ?? randomUUID(),
        network: options.network,
        leaseRegistry: options.leaseRegistry,
        onEvent: options.onEvent,
    });
    const { operationId, network, leaseRegistry, onEvent } = frozenOptions;
    let flights: Map<string, Promise<PreparedSingleSend>>;
    try {
        if (!operationId || !leaseRegistry) {
            throw error('INVALID_PREPARE_OPTIONS', 'operationId and leaseRegistry are required');
        }
        leaseRegistry.assertReconciled();
        const existing = leaseRegistry.get(operationId);
        if (existing?.prepared) {
            if (!preparedContexts.has(existing.prepared)) {
                return Promise.reject(error('INVALID_PREPARED', 'the registry returned an untrusted prepared context'));
            }
            return Promise.resolve(existing.prepared as PreparedSingleSend);
        }
        if (existing) {
            return Promise.reject(
                error('PREPARED_CONTEXT_UNAVAILABLE', 'a restored operation cannot be reconstructed as a new prepare'),
            );
        }
        flights = prepareFlights.get(leaseRegistry) ?? new Map();
        prepareFlights.set(leaseRegistry, flights);
        const flight = flights.get(operationId);
        if (flight) {
            return flight;
        }
        leaseRegistry.assertAvailable(
            network,
            frozenInputTokenUtxos.map((utxo) => singleSendOutpoint(utxo)),
            operationId,
        );
    } catch (caught) {
        return Promise.reject(caught);
    }

    let acquired = false;
    const running = (async () => {
        try {
            const constructed = await constructSingleSend(
                signer,
                utxoProvider,
                chainProvider,
                minterAddr,
                frozenInputTokenUtxos,
                frozenReceivers,
                tokenChangeAddress,
                feeRate,
                network,
            );
            const guardRequest = deepFreeze({
                psbtHex: constructed.guardPsbt.toHex(),
                options: constructed.guardPsbt.psbtOptions(),
            });
            const sendRequest = deepFreeze({
                psbtHex: constructed.sendPsbt.toHex(),
                options: constructed.sendPsbt.psbtOptions(),
            });
            const tokenInputs = constructed.tracableTokens.map((traced, index) => {
                const utxo = frozenInputTokenUtxos[index];
                return {
                    txId: utxo.txId,
                    outputIndex: utxo.outputIndex,
                    script: utxo.script,
                    satoshis: utxo.satoshis,
                    txHashPreimage: utxo.txHashPreimage,
                    txoStateHashes: [...utxo.txoStateHashes],
                    state: { ...utxo.state },
                    backtrace: {
                        prevTxHex: traced.trace.prevTxHex,
                        prevTxInput: traced.trace.prevTxInput,
                        prevTxState: [...traced.trace.prevTxState],
                        prevPrevTxHex: traced.trace.prevPrevTxHex,
                    },
                };
            });
            const inputSnapshot = deepFreeze<SingleSendInputSnapshot>({
                tokenInputs,
                feeInputs: constructed.utxos.map(cloneUtxo),
                guardCovenantOutput: outputSnapshot(constructed.guardPsbt.getStatefulCovenantUtxo(1)),
                guardFeeChangeOutput: outputSnapshot(constructed.guardPsbt.getUtxo(2)),
            });
            const constructionSummary = deepFreeze<SingleSendConstructionSummary>({
                network: network,
                minterAddr,
                feeRate,
                tokenChangeAddress,
                feeChangeAddress: constructed.changeAddress,
                receivers: frozenReceivers.map((receiver) => ({ ...receiver })),
                changeTokenOutputIndex: constructed.changeTokenOutputIndex,
                guardUnsignedTxHex: unsignedHex(constructed.guardPsbt),
                sendUnsignedTxHex: unsignedHex(constructed.sendPsbt),
                inputDigest: digest(inputSnapshot),
            });
            const guardTxId = constructed.guardPsbt.unsignedTx.getId();
            const sendTxId = constructed.sendPsbt.unsignedTx.getId();
            const inputOutpoints = [
                ...frozenInputTokenUtxos.map((utxo) => singleSendOutpoint(utxo)),
                ...constructed.utxos.map((utxo) => singleSendOutpoint(utxo)),
            ];
            const constructionDigest = digest(constructionSummary);
            const lease = Object.freeze({
                operationId,
                network: network as SupportedNetwork,
                constructionDigest,
                inputOutpoints: Object.freeze(inputOutpoints),
            });
            const guardRequestDigest = singleSendRequestDigest(guardRequest);
            const sendRequestDigest = singleSendRequestDigest(sendRequest);
            const prepared = Object.freeze({
                kind: 'ft-single-send-v1' as const,
                operationId,
                network: network,
                guardRequest,
                sendRequest,
                guardRequestDigest,
                sendRequestDigest,
                requestDigests: Object.freeze({ guard: guardRequestDigest, send: sendRequestDigest }),
                constructionDigest,
                constructionSummary,
                inputSnapshot,
                guardTxId,
                sendTxId,
                guardPsbt: constructed.guardPsbt,
                sendPsbt: constructed.sendPsbt,
                originalGuardPsbt: constructed.guardPsbt,
                originalSendPsbt: constructed.sendPsbt,
                outputTokens: constructed.outputTokens,
                changeTokenOutputIndex: constructed.changeTokenOutputIndex,
                lease,
            });
            preparedContexts.add(prepared);
            mutableContexts.set(prepared, {
                state: 'PREPARED',
                seq: 0,
                registry: leaseRegistry,
                signer,
                utxoProvider,
                chainProvider,
                onEvent: onEvent,
                guard: newLeg(),
                send: newLeg(),
                guardConfirmations: 0,
                guardAccepted: false,
                guardMarkedSpent: false,
                sendAuthorized: false,
                completionInFlight: false,
                journalCompleted: false,
            });
            try {
                leaseRegistry.acquire({ ...lease, prepared });
                acquired = true;
                emit(prepared, 'PREPARED', null);
                return prepared;
            } catch (caught) {
                preparedContexts.delete(prepared);
                mutableContexts.delete(prepared);
                throw caught;
            }
        } catch (caught) {
            if (acquired) {
                leaseRegistry.release(operationId);
            }
            throw caught;
        }
    })();
    flights.set(operationId, running);
    const clear = () => flights.delete(operationId);
    running.then(clear, clear);
    return running;
}

function assertOriginalIntact(prepared: PreparedSingleSend, leg: SingleSendLeg): void {
    const psbt = leg === 'guard' ? prepared.guardPsbt : prepared.sendPsbt;
    const request = leg === 'guard' ? prepared.guardRequest : prepared.sendRequest;
    if (psbt.toHex() !== request.psbtHex || digest(psbt.psbtOptions()) !== digest(request.options)) {
        throw error('PREPARED_PSBT_MUTATED', `${leg} no longer matches its unsigned request`);
    }
}

function exactlyOneString(value: unknown, leg: SingleSendLeg): string {
    if (!Array.isArray(value) || value.length !== 1 || typeof value[0] !== 'string' || value[0].length === 0) {
        throw error('INVALID_SIGNATURE_RESULT', `${leg} signing must return exactly one non-empty string`);
    }
    return value[0];
}

export async function signSingleSendGuard(prepared: PreparedSingleSend): Promise<string> {
    const { mutable, flight } = beginAsyncOperation(prepared, 'guard-sign', 'PREPARED');
    try {
        assertOriginalIntact(prepared, 'guard');
        if (mutable.guard.signPending || mutable.guard.signed) {
            throw error('INVALID_STATE', 'guard signing was already requested');
        }
        mutable.guard.signPending = true;
        emit(prepared, 'GUARD_APPROVAL', 'guard');
        const results: unknown = await mutable.signer.signPsbts([prepared.guardRequest]);
        assertAsyncContinuation(prepared, flight, 'PREPARED');
        const signed = exactlyOneString(results, 'guard');
        mutable.guard.signedHex = signed;
        mutable.guard.signed = true;
        return signed;
    } finally {
        mutable.guard.signPending = false;
        endAsyncOperation(prepared, flight);
    }
}

async function authorizeSendWithFlight(
    prepared: PreparedSingleSend,
    verifier: SingleSendFreshVerifier,
    flight: AsyncFlight,
): Promise<SingleSendSignRequest> {
    const mutable = assertAsyncContinuation(prepared, flight, 'GUARD_CONFIRMED');
    if (mutable.sendAuthorized || mutable.send.signPending || mutable.send.signed) {
        throw error('INVALID_STATE', 'send signing was already authorized or requested');
    }
    await verifyFresh(prepared, verifier, flight);
    await recheckGuardConfirmation(prepared, flight, 'GUARD_CONFIRMED');
    const current = assertAsyncContinuation(prepared, flight, 'GUARD_CONFIRMED');
    if (current.sendAuthorized || current.send.signPending || current.send.signed) {
        throw error('INVALID_STATE', 'send signing was authorized by a conflicting transition');
    }
    current.sendAuthorized = true;
    emit(prepared, 'SEND_APPROVAL', 'send');
    return prepared.sendRequest;
}

export async function authorizeSingleSendSendSignature(
    prepared: PreparedSingleSend,
    verifier: SingleSendFreshVerifier,
): Promise<SingleSendSignRequest> {
    const { flight } = beginAsyncOperation(prepared, 'send-authorize', 'GUARD_CONFIRMED');
    try {
        const request = await authorizeSendWithFlight(prepared, verifier, flight);
        await recheckGuardConfirmation(prepared, flight, 'GUARD_CONFIRMED');
        assertAsyncContinuation(prepared, flight, 'GUARD_CONFIRMED');
        return request;
    } finally {
        endAsyncOperation(prepared, flight);
    }
}

export async function signSingleSendSend(
    prepared: PreparedSingleSend,
    verifier: SingleSendFreshVerifier,
): Promise<string> {
    const { mutable, flight } = beginAsyncOperation(prepared, 'send-sign', 'GUARD_CONFIRMED');
    try {
        if (mutable.send.signPending || mutable.send.signed) {
            throw error('INVALID_STATE', 'send signing was already requested');
        }
        if (!mutable.sendAuthorized) {
            await authorizeSendWithFlight(prepared, verifier, flight);
        } else {
            await verifyFresh(prepared, verifier, flight);
        }
        await recheckGuardConfirmation(prepared, flight, 'GUARD_CONFIRMED');
        assertAsyncContinuation(prepared, flight, 'GUARD_CONFIRMED');
        assertOriginalIntact(prepared, 'send');
        mutable.send.signPending = true;
        const results: unknown = await mutable.signer.signPsbts([prepared.sendRequest]);
        assertAsyncContinuation(prepared, flight, 'GUARD_CONFIRMED');
        await recheckGuardConfirmation(prepared, flight, 'GUARD_CONFIRMED');
        assertAsyncContinuation(prepared, flight, 'GUARD_CONFIRMED');
        const signed = exactlyOneString(results, 'send');
        mutable.send.signedHex = signed;
        mutable.send.signed = true;
        return signed;
    } finally {
        mutable.send.signPending = false;
        endAsyncOperation(prepared, flight);
    }
}

function signingInputIndexes(request: SingleSendSignRequest): Set<number> {
    return new Set((request.options?.toSignInputs ?? []).map((input) => input.index));
}

function psbtSemantics(value: unknown): unknown {
    if (Array.isArray(value)) {
        return value.length === 0 ? undefined : value.map(psbtSemantics);
    }
    if (value && typeof value === 'object' && !(value instanceof Uint8Array)) {
        const result: Record<string, unknown> = {};
        for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
            const normalized = psbtSemantics(child);
            if (normalized !== undefined) {
                result[key] = normalized;
            }
        }
        return result;
    }
    return value;
}

function assertSignedPsbtShape(original: Psbt, signed: Psbt, request: SingleSendSignRequest): void {
    if (canonical(psbtSemantics(original.data.outputs)) !== canonical(psbtSemantics(signed.data.outputs))) {
        throw error('SIGNED_PSBT_MISMATCH', 'signed PSBT output metadata changed');
    }
    if (
        canonical(psbtSemantics(original.data.globalMap.unknownKeyVals)) !==
            canonical(psbtSemantics(signed.data.globalMap.unknownKeyVals)) ||
        canonical(psbtSemantics(original.data.globalMap.globalXpub)) !==
            canonical(psbtSemantics(signed.data.globalMap.globalXpub))
    ) {
        throw error('SIGNED_PSBT_MISMATCH', 'signed PSBT global metadata changed');
    }
    const signable = signingInputIndexes(request);
    const signatureKeys = new Set(['partialSig', 'tapScriptSig', 'tapKeySig']);
    const signerMetadataKeys = new Set(['tapInternalKey', 'bip32Derivation', 'tapBip32Derivation']);
    for (let index = 0; index < original.data.inputs.length; index += 1) {
        const before = original.data.inputs[index] as Record<string, unknown>;
        const after = signed.data.inputs[index] as Record<string, unknown>;
        const keys = new Set([...Object.keys(before), ...Object.keys(after)]);
        for (const key of keys) {
            const beforeValue = psbtSemantics(before[key]);
            const afterValue = psbtSemantics(after[key]);
            if (canonical(beforeValue) === canonical(afterValue)) {
                continue;
            }
            const canAddSignature = signable.has(index) && signatureKeys.has(key) && beforeValue === undefined;
            const canAddSignerMetadata =
                signable.has(index) && signerMetadataKeys.has(key) && beforeValue === undefined;
            if (!canAddSignature && !canAddSignerMetadata) {
                throw error('SIGNED_PSBT_MISMATCH', `unapproved PSBT change at input ${index}.${key}`);
            }
        }
        const inputRequests = (request.options?.toSignInputs ?? []).filter((input) => input.index === index);
        const signatureCount = (input: Record<string, unknown>) =>
            (input.tapKeySig === undefined ? 0 : 1) +
            ((input.tapScriptSig as unknown[] | undefined)?.length ?? 0) +
            ((input.partialSig as unknown[] | undefined)?.length ?? 0);
        if (signatureCount(after) - signatureCount(before) > inputRequests.length) {
            throw error('SIGNED_PSBT_MISMATCH', `extra signature material at input ${index}`);
        }
        const beforeTapScriptSig = new Set(((before.tapScriptSig as unknown[] | undefined) ?? []).map(canonical));
        const newTapScriptSig = ((after.tapScriptSig as Array<{ leafHash: Uint8Array }> | undefined) ?? []).filter(
            (signature) => !beforeTapScriptSig.has(canonical(signature)),
        );
        const requestedLeaves = new Set(
            inputRequests
                .map((input) => input.tapLeafHashToSign)
                .filter((leafHash): leafHash is string => typeof leafHash === 'string'),
        );
        for (const signature of newTapScriptSig) {
            if (requestedLeaves.size > 0 && !requestedLeaves.has(Buffer.from(signature.leafHash).toString('hex'))) {
                throw error('SIGNED_PSBT_MISMATCH', `unrequested tapLeaf signature at input ${index}`);
            }
        }
        if (
            before.tapKeySig === undefined &&
            after.tapKeySig !== undefined &&
            !inputRequests.some((input) => input.tapLeafHashToSign === undefined)
        ) {
            throw error('SIGNED_PSBT_MISMATCH', `unrequested key-path signature at input ${index}`);
        }
    }
}

function parseSignedPsbt(prepared: PreparedSingleSend, leg: SingleSendLeg, signedHex: unknown): Psbt {
    if (typeof signedHex !== 'string' || signedHex.length === 0) {
        throw error('INVALID_SIGNATURE_RESULT', `${leg} finalize accepts exactly one signed PSBT string`);
    }
    assertOriginalIntact(prepared, leg);
    let signed: Psbt;
    try {
        signed = Psbt.fromHex(signedHex);
    } catch (caught) {
        throw error('INVALID_SIGNATURE_RESULT', `${leg} signed PSBT is not valid hex`, caught);
    }
    const original = leg === 'guard' ? prepared.guardPsbt : prepared.sendPsbt;
    const request = leg === 'guard' ? prepared.guardRequest : prepared.sendRequest;
    const expectedUnsigned =
        leg === 'guard'
            ? prepared.constructionSummary.guardUnsignedTxHex
            : prepared.constructionSummary.sendUnsignedTxHex;
    if (Buffer.from(signed.data.getTransaction()).toString('hex') !== expectedUnsigned) {
        throw error('SIGNED_PSBT_MISMATCH', `${leg} signed PSBT has a different unsigned transaction`);
    }
    if (original.inputCount !== signed.inputCount || original.txOutputs.length !== signed.txOutputs.length) {
        throw error('SIGNED_PSBT_MISMATCH', `${leg} signed PSBT input/output count changed`);
    }
    assertSignedPsbtShape(Psbt.fromHex(request.psbtHex), signed, request);
    return signed;
}

function assertFinalTransaction(prepared: PreparedSingleSend, leg: SingleSendLeg, raw: string): string {
    const expectedUnsigned =
        leg === 'guard'
            ? prepared.constructionSummary.guardUnsignedTxHex
            : prepared.constructionSummary.sendUnsignedTxHex;
    let transaction: Transaction;
    try {
        transaction = Transaction.fromHex(raw);
    } catch (caught) {
        throw error('FINAL_RAW_INVALID', `${leg} final transaction is not valid raw hex`, caught);
    }
    if (Buffer.from(transaction.toBuffer(undefined, 0, false)).toString('hex') !== expectedUnsigned) {
        throw error('FINAL_RAW_MISMATCH', `${leg} final raw changed more than witness data`);
    }
    const txid = transaction.getId();
    const expectedTxId = leg === 'guard' ? prepared.guardTxId : prepared.sendTxId;
    if (txid !== expectedTxId) {
        throw error('FINAL_RAW_MISMATCH', `${leg} final raw txid does not match the prepared transaction`);
    }
    return txid;
}

function makeFinalLegEvidence(psbt: ExtPsbt, raw: string, txid: string): FinalLegEvidence {
    return Object.freeze({ raw, txid, psbtHex: psbt.toHex() });
}

function assertFinalLegEvidence(prepared: PreparedSingleSend, leg: SingleSendLeg): FinalLegEvidence {
    const final = context(prepared)[leg].final;
    const evidence = context(prepared)[leg].evidence;
    const psbt = leg === 'guard' ? prepared.guardPsbt : prepared.sendPsbt;
    if (!final || !evidence || final.psbt !== psbt) {
        throw error('FINAL_EVIDENCE_MISMATCH', `${leg} private final evidence is unavailable`);
    }
    try {
        if (final.raw !== evidence.raw || final.txid !== evidence.txid || psbt.toHex() !== evidence.psbtHex) {
            throw error('FINAL_EVIDENCE_MISMATCH', `${leg} final PSBT or returned fields were mutated`);
        }
        const txid = assertFinalTransaction(prepared, leg, evidence.raw);
        if (txid !== evidence.txid) {
            throw error('FINAL_EVIDENCE_MISMATCH', `${leg} raw does not match its private txid evidence`);
        }
    } catch (caught) {
        if ((caught as { code?: string }).code === 'FINAL_EVIDENCE_MISMATCH') {
            throw caught;
        }
        throw error('FINAL_EVIDENCE_MISMATCH', `${leg} raw does not match the prepared transaction`, caught);
    }
    return evidence;
}

function immutableFTUtxos(utxos: CAT20Utxo[]): CAT20Utxo[] {
    return deepFreeze(
        utxos.map((utxo) => ({
            ...utxo,
            txoStateHashes: [...utxo.txoStateHashes] as CAT20Utxo['txoStateHashes'],
            state: { ...utxo.state },
        })),
    );
}

function immutableFeeUtxo(utxo: ReturnType<ExtPsbt['getChangeUTXO']>): ReturnType<ExtPsbt['getChangeUTXO']> {
    if (!utxo) {
        return utxo;
    }
    return deepFreeze({
        ...utxo,
        txoStateHashes: [...utxo.txoStateHashes] as CAT20Utxo['txoStateHashes'],
    });
}

function normalizedSigRequests(options: ReturnType<ExtPsbt['psbtOptions']>): unknown {
    return {
        autoFinalized: options?.autoFinalized,
        toSignInputs: [...new Set((options?.toSignInputs ?? []).map(canonical))].sort(),
    };
}

function assertMetadataRetained(original: ExtPsbt, request: SingleSendSignRequest, covenants: unknown[]): void {
    if (
        canonical(normalizedSigRequests(original.psbtOptions())) !== canonical(normalizedSigRequests(request.options))
    ) {
        throw error('EXTPSBT_METADATA_LOST', 'sigRequest metadata changed during finalization');
    }
    for (let index = 0; index < covenants.length; index += 1) {
        if (original.getInputCovernant(index) !== covenants[index]) {
            throw error('EXTPSBT_METADATA_LOST', `covenant metadata changed at input ${index}`);
        }
    }
}

export function finalizeSingleSendGuard(prepared: PreparedSingleSend, signedGuardHex: string): FinalizedSingleSendLeg {
    const mutable = context(prepared);
    assertNoAsyncOperation(mutable);
    assertState(prepared, 'PREPARED');
    assertLease(prepared);
    if (mutable.guard.combineConsumed) {
        throw error('INVALID_STATE', 'the original guard ExtPsbt was already consumed');
    }
    const signed = parseSignedPsbt(prepared, 'guard', signedGuardHex);
    if (!mutable.guard.signed || mutable.guard.signedHex !== signedGuardHex) {
        throw error(
            'SIGNATURE_NOT_AUTHORIZED',
            'guard finalize only accepts the exact SDK-authorized signature result',
        );
    }
    const original = prepared.guardPsbt;
    const covenants = original.data.inputs.map((_, index) => original.getInputCovernant(index));
    mutable.guard.combineConsumed = true;
    try {
        original.combine(signed).finalizeAllInputs();
        assertMetadataRetained(original, prepared.guardRequest, covenants);
        const raw = original.extractTransaction().toHex();
        const txid = assertFinalTransaction(prepared, 'guard', raw);
        const final = Object.freeze({ raw, txid, psbt: original });
        mutable.guard.final = final;
        mutable.guard.evidence = makeFinalLegEvidence(original, raw, txid);
        transition(prepared, 'GUARD_FINALIZED', 'guard');
        return final;
    } catch (caught) {
        abort(prepared);
        throw caught;
    }
}

export async function finalizeSingleSendSend(
    prepared: PreparedSingleSend,
    signedSendHex: string,
    verifier: SingleSendFreshVerifier,
): Promise<FinalizedSingleSendSend> {
    const { mutable, flight } = beginAsyncOperation(prepared, 'send-finalize', 'GUARD_CONFIRMED');
    try {
        if (!mutable.sendAuthorized) {
            throw error('SEND_NOT_AUTHORIZED', 'send approval must be authorized after guard confirmation');
        }
        if (mutable.send.combineConsumed) {
            throw error('INVALID_STATE', 'the original send ExtPsbt was already consumed');
        }
        await verifyFresh(prepared, verifier, flight);
        await recheckGuardConfirmation(prepared, flight, 'GUARD_CONFIRMED');
        assertAsyncContinuation(prepared, flight, 'GUARD_CONFIRMED');
        const signed = parseSignedPsbt(prepared, 'send', signedSendHex);
        if (!mutable.send.signed || mutable.send.signedHex !== signedSendHex) {
            throw error(
                'SIGNATURE_NOT_AUTHORIZED',
                'send finalize only accepts the exact SDK-authorized signature result',
            );
        }
        const original = prepared.sendPsbt;
        const covenants = original.data.inputs.map((_, index) => original.getInputCovernant(index));
        mutable.send.combineConsumed = true;
        try {
            original.combine(signed).finalizeAllInputs();
            assertMetadataRetained(original, prepared.sendRequest, covenants);
            const raw = original.extractTransaction().toHex();
            const txid = assertFinalTransaction(prepared, 'send', raw);
            const newFTUtxos = immutableFTUtxos(
                prepared.outputTokens
                    .filter((outputToken) => typeof outputToken !== 'undefined')
                    .map((covenant, index) => ({
                        ...original.getStatefulCovenantUtxo(index + 1),
                        state: covenant.state,
                    })),
            );
            const newFeeUtxo = immutableFeeUtxo(original.getChangeUTXO());
            const final = Object.freeze({
                raw,
                txid,
                psbt: original,
                newFTUtxos,
                changeTokenOutputIndex: prepared.changeTokenOutputIndex,
                newFeeUtxo,
            });
            mutable.send.final = final;
            mutable.send.evidence = makeFinalLegEvidence(original, raw, txid);
            mutable.newFTUtxos = newFTUtxos;
            mutable.newFeeUtxo = newFeeUtxo;
            transition(prepared, 'SEND_FINALIZED', 'send');
            return final;
        } catch (caught) {
            abort(prepared);
            throw caught;
        }
    } finally {
        endAsyncOperation(prepared, flight);
    }
}

function guardInputOutpoints(raw: string): string[] {
    return Transaction.fromHex(raw).ins.map((input) =>
        singleSendOutpoint({
            txId: Buffer.from(input.hash).reverse().toString('hex'),
            outputIndex: input.index,
        }),
    );
}

function freshFailure(message: string): never {
    throw error('FRESH_VERIFICATION_FAILED', message);
}

async function verifyFresh(
    prepared: PreparedSingleSend,
    verifier: SingleSendFreshVerifier,
    flight: AsyncFlight,
): Promise<SingleSendFreshEvidence> {
    const mutable = assertAsyncContinuation(prepared, flight, 'GUARD_CONFIRMED', 'SEND_FINALIZED');
    if (!mutable.guard.final || !verifier || typeof verifier.verify !== 'function') {
        abort(prepared);
        freshFailure('a final guard and an injected fresh verifier are required');
    }
    const guardFinalRawHex = assertFinalLegEvidence(prepared, 'guard').raw;
    const confirmations = await recheckGuardConfirmation(prepared, flight, 'GUARD_CONFIRMED', 'SEND_FINALIZED');
    assertAsyncContinuation(prepared, flight, 'GUARD_CONFIRMED', 'SEND_FINALIZED');
    try {
        const evidence = await verifier.verify({
            operationId: prepared.operationId,
            network: prepared.network,
            confirmations,
            constructionSummary: prepared.constructionSummary,
            constructionDigest: prepared.constructionDigest,
            inputSnapshot: prepared.inputSnapshot,
            guardFinalRawHex,
            guardTxId: prepared.guardTxId,
            sendUnsignedTxHex: prepared.constructionSummary.sendUnsignedTxHex,
        });
        assertAsyncContinuation(prepared, flight, 'GUARD_CONFIRMED', 'SEND_FINALIZED');
        await recheckGuardConfirmation(prepared, flight, 'GUARD_CONFIRMED', 'SEND_FINALIZED');
        assertAsyncContinuation(prepared, flight, 'GUARD_CONFIRMED', 'SEND_FINALIZED');
        if (assertFinalLegEvidence(prepared, 'guard').raw !== guardFinalRawHex) {
            freshFailure('final guard evidence changed while fresh verification was pending');
        }
        if (!evidence || evidence.network !== prepared.network) {
            freshFailure('network evidence is missing or different');
        }
        if (evidence.constructionDigest !== prepared.constructionDigest) {
            freshFailure('genesis, receiver, fee, change or ordering digest drifted');
        }
        if (evidence.guardFinalRawHex !== guardFinalRawHex) {
            freshFailure('verifier did not inspect the final guard raw');
        }
        if (evidence.sendUnsignedTxHex !== prepared.constructionSummary.sendUnsignedTxHex) {
            freshFailure('verifier did not inspect the prepared send transaction');
        }
        if (
            !Array.isArray(evidence.tokenInputs) ||
            evidence.tokenInputs.length !== prepared.inputSnapshot.tokenInputs.length
        ) {
            freshFailure('original CAT20 input evidence is incomplete');
        }
        for (let index = 0; index < prepared.inputSnapshot.tokenInputs.length; index += 1) {
            const expected = prepared.inputSnapshot.tokenInputs[index];
            const actual = evidence.tokenInputs[index];
            if (!actual || actual.outpoint !== singleSendOutpoint(expected) || actual.unspent !== true) {
                freshFailure(`original CAT20 input ${index} is spent or missing`);
            }
            if (
                actual.script !== expected.script ||
                actual.satoshis !== expected.satoshis ||
                actual.ownerAddr !== expected.state.ownerAddr ||
                actual.amount !== expected.state.amount
            ) {
                freshFailure(`original CAT20 prevout, owner or state drifted at input ${index}`);
            }
            if (actual.backtraceDigest !== digest(expected.backtrace)) {
                freshFailure(`original CAT20 backtrace drifted at input ${index}`);
            }
        }
        const expectedOutputs = [
            prepared.inputSnapshot.guardCovenantOutput,
            prepared.inputSnapshot.guardFeeChangeOutput,
        ];
        const actualOutputs = [evidence.guardCovenantOutput, evidence.guardFeeChangeOutput];
        for (let index = 0; index < expectedOutputs.length; index += 1) {
            const expected = expectedOutputs[index];
            const actual = actualOutputs[index];
            if (
                !actual ||
                actual.outpoint !== singleSendOutpoint(expected) ||
                actual.unspent !== true ||
                actual.script !== expected.script ||
                actual.satoshis !== expected.satoshis
            ) {
                freshFailure(index === 0 ? 'guard covenant output :1 drifted' : 'guard fee-change output :2 drifted');
            }
        }
        const expectedGuardInputs = guardInputOutpoints(guardFinalRawHex);
        const expectedFeeInputs = prepared.inputSnapshot.feeInputs.map((utxo) => singleSendOutpoint(utxo));
        if (canonical(expectedGuardInputs) !== canonical(expectedFeeInputs)) {
            freshFailure('final guard does not spend exactly the prepared original fee inputs');
        }
        if (
            !Array.isArray(evidence.guardInputOutpoints) ||
            canonical(evidence.guardInputOutpoints) !== canonical(expectedGuardInputs)
        ) {
            freshFailure('verifier guard input evidence does not match the final guard raw');
        }
        if (!Array.isArray(evidence.guardFeeInputs) || evidence.guardFeeInputs.length !== expectedFeeInputs.length) {
            freshFailure('guard original-fee spend evidence is incomplete');
        }
        for (let index = 0; index < expectedFeeInputs.length; index += 1) {
            const actual = evidence.guardFeeInputs[index];
            if (!actual || actual.outpoint !== expectedFeeInputs[index] || actual.spentByTxId !== prepared.guardTxId) {
                freshFailure(`guard original fee input ${index} was not spent by this final guard`);
            }
        }
        emit(prepared, 'FRESH_VERIFIED', 'send');
        return evidence;
    } catch (caught) {
        abort(prepared);
        throw caught;
    }
}

function markGuardInputsSpent(prepared: PreparedSingleSend): void {
    const mutable = context(prepared);
    if (mutable.guardMarkedSpent) {
        return;
    }
    if (!mutable.guard.final) {
        throw error('INVALID_STATE', 'cannot mark an unfinalized guard spent');
    }
    const evidence = assertFinalLegEvidence(prepared, 'guard');
    markSpent(mutable.utxoProvider, Transaction.fromHex(evidence.raw));
    mutable.guardMarkedSpent = true;
}

export interface WaitForGuardConfirmationOptions {
    timeoutMs?: number;
    pollIntervalMs?: number;
    signal?: AbortSignal;
}

export interface WaitForSingleSendSendConfirmationOptions extends WaitForGuardConfirmationOptions {
    onError?: (error: unknown) => 'rejected' | 'unknown';
}

function confirmationEvidence(prepared: PreparedSingleSend, confirmations: number): SingleSendConfirmationEvidence {
    const mutable = context(prepared);
    const evidence = assertFinalLegEvidence(prepared, 'guard');
    const broadcastRaw = mutable.guard.broadcastRaw ?? evidence.raw;
    if (broadcastRaw !== evidence.raw) {
        throw error('BROADCAST_RAW_MISMATCH', 'guard broadcast raw differs from private final evidence');
    }
    return Object.freeze({
        raw: evidence.raw,
        broadcastRaw,
        txid: evidence.txid,
        confirmations,
    });
}

function delay(ms: number, signal?: AbortSignal): Promise<void> {
    return new Promise((resolve) => {
        if (signal?.aborted) {
            resolve();
            return;
        }
        const timer = setTimeout(done, ms);
        function done() {
            clearTimeout(timer);
            signal?.removeEventListener('abort', done);
            resolve();
        }
        signal?.addEventListener('abort', done, { once: true });
    });
}

export async function waitForSingleSendGuardConfirmation(
    prepared: PreparedSingleSend,
    options: WaitForGuardConfirmationOptions = {},
): Promise<SingleSendConfirmationEvidence> {
    const states: SequentialSingleSendState[] = ['GUARD_BROADCAST', 'GUARD_BROADCAST_UNKNOWN', 'GUARD_CONFIRMED'];
    const { mutable, flight } = beginAsyncOperation(prepared, 'guard-confirmation', ...states);
    const started = performance.now();
    const timeoutMs = options.timeoutMs ?? 0;
    try {
        for (;;) {
            assertAsyncContinuation(prepared, flight, ...states);
            if (options.signal?.aborted) {
                return confirmationEvidence(prepared, mutable.guardConfirmations);
            }
            let confirmations: number;
            try {
                confirmations = await mutable.chainProvider.getConfirmations(prepared.guardTxId);
            } catch (caught) {
                assertAsyncContinuation(prepared, flight, ...states);
                throw error('CONFIRMATION_QUERY_FAILED', 'pinned guard confirmation query failed', caught);
            }
            assertAsyncContinuation(prepared, flight, ...states);
            if (!Number.isInteger(confirmations) || confirmations < 0) {
                throw error('CONFIRMATION_QUERY_FAILED', 'pinned provider returned invalid confirmations');
            }
            mutable.guardConfirmations = confirmations;
            if (confirmations >= 1) {
                if (mutable.state === 'GUARD_BROADCAST_UNKNOWN') {
                    mutable.guardAccepted = true;
                    transition(prepared, 'GUARD_BROADCAST', 'guard');
                }
                markGuardInputsSpent(prepared);
                if (mutable.state === 'GUARD_BROADCAST') {
                    transition(prepared, 'GUARD_CONFIRMED', 'guard');
                }
                assertAsyncContinuation(prepared, flight, ...states);
                return confirmationEvidence(prepared, confirmations);
            }
            if (mutable.state === 'GUARD_CONFIRMED') {
                abort(prepared);
                throw error('GUARD_NOT_CONFIRMED', 'guard was reorganized out before send broadcast');
            }
            if (timeoutMs <= 0 || performance.now() - started >= timeoutMs) {
                return confirmationEvidence(prepared, 0);
            }
            const remaining = timeoutMs - (performance.now() - started);
            await delay(Math.max(1, Math.min(options.pollIntervalMs ?? 1000, remaining)), options.signal);
        }
    } finally {
        endAsyncOperation(prepared, flight);
    }
}

function sendConfirmationEvidence(prepared: PreparedSingleSend, confirmations: number): SingleSendConfirmationEvidence {
    const mutable = context(prepared);
    const evidence = assertFinalLegEvidence(prepared, 'send');
    const broadcastRaw = mutable.send.broadcastRaw;
    if (!broadcastRaw || broadcastRaw !== evidence.raw) {
        throw error('BROADCAST_RAW_MISMATCH', 'send broadcast raw differs from private final evidence');
    }
    return Object.freeze({
        raw: evidence.raw,
        broadcastRaw,
        txid: evidence.txid,
        confirmations,
    });
}

export async function waitForSingleSendSendConfirmation(
    prepared: PreparedSingleSend,
    options: WaitForSingleSendSendConfirmationOptions = {},
): Promise<SingleSendConfirmationEvidence> {
    const { mutable, flight } = beginAsyncOperation(prepared, 'send-confirmation', 'SEND_BROADCAST_UNKNOWN');
    const started = performance.now();
    const timeoutMs = options.timeoutMs ?? 0;
    try {
        assertFinalLegEvidence(prepared, 'send');
        for (;;) {
            assertAsyncContinuation(prepared, flight, 'SEND_BROADCAST_UNKNOWN');
            assertFinalLegEvidence(prepared, 'send');
            if (options.signal?.aborted) {
                return sendConfirmationEvidence(prepared, 0);
            }
            let confirmations: number;
            try {
                confirmations = await mutable.chainProvider.getConfirmations(prepared.sendTxId);
            } catch (caught) {
                assertAsyncContinuation(prepared, flight, 'SEND_BROADCAST_UNKNOWN');
                assertFinalLegEvidence(prepared, 'send');
                let rejected = false;
                try {
                    rejected = options.onError?.(caught) === 'rejected';
                } catch {
                    rejected = false;
                }
                if (rejected) {
                    throw error(
                        'SEND_BROADCAST_REJECTED',
                        'pinned provider explicitly rejected the original send; UNKNOWN is retained',
                        caught,
                    );
                }
                throw error('CONFIRMATION_QUERY_FAILED', 'pinned send confirmation query failed', caught);
            }
            assertAsyncContinuation(prepared, flight, 'SEND_BROADCAST_UNKNOWN');
            assertFinalLegEvidence(prepared, 'send');
            if (!Number.isInteger(confirmations) || confirmations < 0) {
                throw error('CONFIRMATION_QUERY_FAILED', 'pinned provider returned invalid send confirmations');
            }
            if (confirmations >= 1) {
                transition(prepared, 'SEND_BROADCAST', 'send');
                assertAsyncContinuation(prepared, flight, 'SEND_BROADCAST');
                assertFinalLegEvidence(prepared, 'send');
                return sendConfirmationEvidence(prepared, confirmations);
            }
            if (timeoutMs <= 0 || performance.now() - started >= timeoutMs) {
                return sendConfirmationEvidence(prepared, 0);
            }
            const remaining = timeoutMs - (performance.now() - started);
            await delay(Math.max(1, Math.min(options.pollIntervalMs ?? 1000, remaining)), options.signal);
        }
    } finally {
        endAsyncOperation(prepared, flight);
    }
}

function broadcastEvidence(prepared: PreparedSingleSend, leg: SingleSendLeg): SingleSendBroadcastEvidence {
    const mutable = context(prepared);
    const evidence = assertFinalLegEvidence(prepared, leg);
    const broadcastRaw = mutable[leg].broadcastRaw;
    if (!broadcastRaw) {
        throw error('INVALID_STATE', `${leg} broadcast evidence is unavailable`);
    }
    if (broadcastRaw !== evidence.raw) {
        throw error('BROADCAST_RAW_MISMATCH', `${leg} broadcast raw differs from private final evidence`);
    }
    return Object.freeze({ raw: evidence.raw, broadcastRaw, txid: evidence.txid });
}

async function broadcastLeg(
    prepared: PreparedSingleSend,
    leg: SingleSendLeg,
    options: SingleSendBroadcastOptions,
    verifier?: SingleSendFreshVerifier,
): Promise<SingleSendBroadcastEvidence> {
    const expectedState = leg === 'guard' ? 'GUARD_FINALIZED' : 'SEND_FINALIZED';
    const { mutable, flight } = beginAsyncOperation(prepared, `${leg}-broadcast`, expectedState);
    const legState = mutable[leg];
    try {
        if (legState.broadcastInFlight || legState.nodeRejected) {
            throw error('INVALID_STATE', `${leg} broadcast is in flight or was explicitly rejected`);
        }
        const evidence = assertFinalLegEvidence(prepared, leg);
        legState.broadcastInFlight = true;
        if (leg === 'send') {
            if (!verifier) {
                throw error('FRESH_VERIFICATION_FAILED', 'send broadcast requires a fresh verifier');
            }
            await verifyFresh(prepared, verifier, flight);
            await recheckGuardConfirmation(prepared, flight, 'SEND_FINALIZED');
        }
        assertAsyncContinuation(prepared, flight, expectedState);
        assertFinalLegEvidence(prepared, leg);
        legState.broadcastRaw = evidence.raw;
        const unknownState = leg === 'guard' ? 'GUARD_BROADCAST_UNKNOWN' : 'SEND_BROADCAST_UNKNOWN';
        let returnedTxId: unknown;
        try {
            returnedTxId = await mutable.chainProvider.broadcast(evidence.raw);
        } catch (caught) {
            try {
                assertAsyncContinuation(prepared, flight, expectedState);
                assertFinalLegEvidence(prepared, leg);
            } catch (continuationFailure) {
                transition(prepared, unknownState, leg);
                throw continuationFailure;
            }
            let disposition: BroadcastErrorDisposition = 'unknown';
            try {
                disposition = options.onError?.(caught) ?? 'unknown';
            } catch {
                disposition = 'unknown';
            }
            if (disposition === 'user-rejected') {
                throw error('BROADCAST_USER_REJECTED', `${leg} was rejected before bytes were sent`, caught);
            }
            if (disposition === 'node-rejected') {
                legState.nodeRejected = true;
                throw error('BROADCAST_NODE_REJECTED', `${leg} was explicitly rejected by the node`, caught);
            }
            transition(prepared, unknownState, leg);
            throw error('BROADCAST_UNKNOWN', `${leg} acceptance is unknown; blind rebroadcast is forbidden`, caught);
        }
        let accepted = false;
        try {
            const recomputedTxId = Transaction.fromHex(evidence.raw).getId();
            accepted =
                typeof returnedTxId === 'string' && returnedTxId === recomputedTxId && returnedTxId === evidence.txid;
            assertAsyncContinuation(prepared, flight, expectedState);
            assertFinalLegEvidence(prepared, leg);
            if (!accepted) {
                throw error('BROADCAST_TXID_MISMATCH', `${leg} returned txid does not match the final raw transaction`);
            }
            if (leg === 'send') {
                await recheckGuardConfirmationAfterSendAcceptance(prepared, flight, 'SEND_FINALIZED');
            }
            assertAsyncContinuation(prepared, flight, expectedState);
            assertFinalLegEvidence(prepared, leg);
            if (legState.broadcastRaw !== evidence.raw) {
                throw error('BROADCAST_RAW_MISMATCH', `${leg} broadcast raw differs from final raw`);
            }
            if (leg === 'guard') {
                mutable.guardAccepted = true;
                transition(prepared, 'GUARD_BROADCAST', 'guard');
                markGuardInputsSpent(prepared);
            } else {
                transition(prepared, 'SEND_BROADCAST', 'send');
            }
            return broadcastEvidence(prepared, leg);
        } catch (caught) {
            if (accepted && leg === 'guard') {
                mutable.guardAccepted = true;
            }
            if (context(prepared).state !== unknownState) {
                transition(prepared, unknownState, leg);
            }
            throw caught;
        }
    } finally {
        legState.broadcastInFlight = false;
        endAsyncOperation(prepared, flight);
    }
}

export function broadcastSingleSendGuard(
    prepared: PreparedSingleSend,
    options: SingleSendBroadcastOptions = {},
): Promise<SingleSendBroadcastEvidence> {
    return broadcastLeg(prepared, 'guard', options);
}

export function broadcastSingleSendSend(
    prepared: PreparedSingleSend,
    verifier: SingleSendFreshVerifier,
    options: SingleSendBroadcastOptions = {},
): Promise<SingleSendBroadcastEvidence> {
    return broadcastLeg(prepared, 'send', options, verifier);
}

export async function completeSingleSend(
    prepared: PreparedSingleSend,
    journal: (result: CompletionJournalEvidence) => Promise<void>,
): Promise<SingleSendResult> {
    const { mutable, flight } = beginAsyncOperation(prepared, 'send-complete', 'SEND_BROADCAST');
    try {
        if (mutable.completionInFlight) {
            throw error('INVALID_STATE', 'send completion is already in flight');
        }
        if (typeof journal !== 'function') {
            throw error('JOURNAL_REQUIRED', 'accepted send must be journaled before local balances and lease release');
        }
        const guardFinal = mutable.guard.final;
        const sendFinal = mutable.send.final;
        if (!guardFinal || !sendFinal || !mutable.newFTUtxos || !mutable.send.broadcastRaw) {
            throw error('INVALID_STATE', 'final guard/send evidence is incomplete');
        }
        const guardEvidence = assertFinalLegEvidence(prepared, 'guard');
        const sendEvidence = assertFinalLegEvidence(prepared, 'send');
        if (mutable.send.broadcastRaw !== sendEvidence.raw) {
            throw error('BROADCAST_RAW_MISMATCH', 'send broadcast raw differs from final raw');
        }
        mutable.completionInFlight = true;
        const journalResult: CompletionJournalEvidence = mutable.completionJournal ?? {
            sendTxId: sendEvidence.txid,
            guardTxId: guardEvidence.txid,
            newFTUtxos: mutable.newFTUtxos,
            changeTokenOutputIndex: prepared.changeTokenOutputIndex,
            guard: {
                ...confirmationEvidence(prepared, mutable.guardConfirmations),
            },
            send: broadcastEvidence(prepared, 'send'),
            guardTxHex: guardEvidence.psbtHex,
            sendTxHex: sendEvidence.psbtHex,
        };
        mutable.completionJournal = journalResult;
        if (!mutable.journalCompleted) {
            await journal(journalResult);
            mutable.journalCompleted = true;
        }
        try {
            assertAsyncContinuation(prepared, flight, 'SEND_BROADCAST');
            assertFinalLegEvidence(prepared, 'guard');
            assertFinalLegEvidence(prepared, 'send');
            await recheckGuardConfirmationAfterSendAcceptance(prepared, flight, 'SEND_BROADCAST');
            assertAsyncContinuation(prepared, flight, 'SEND_BROADCAST');
            assertFinalLegEvidence(prepared, 'guard');
            assertFinalLegEvidence(prepared, 'send');
        } catch (caught) {
            if (context(prepared).state !== 'SEND_BROADCAST_UNKNOWN') {
                transition(prepared, 'SEND_BROADCAST_UNKNOWN', 'send');
            }
            throw caught;
        }
        markSpent(mutable.utxoProvider, Transaction.fromHex(sendEvidence.raw));
        mutable.utxoProvider.addNewUTXO(mutable.newFeeUtxo);
        mutable.registry.release(prepared.operationId);
        transition(prepared, 'DONE', 'send');
        return Object.freeze({
            guardTx: guardFinal.psbt,
            sendTx: sendFinal.psbt,
            sendTxId: sendEvidence.txid,
            guardTxId: guardEvidence.txid,
            newFTUtxos: mutable.newFTUtxos,
            changeTokenOutputIndex: prepared.changeTokenOutputIndex,
            guard: confirmationEvidence(prepared, mutable.guardConfirmations),
            send: broadcastEvidence(prepared, 'send'),
        });
    } finally {
        mutable.completionInFlight = false;
        endAsyncOperation(prepared, flight);
    }
}

export async function abortSingleSend(prepared: PreparedSingleSend, options: SingleSendAbortOptions): Promise<void> {
    const mutable = context(prepared);
    assertNoAsyncOperation(mutable);
    if (options.userConfirmed !== true) {
        throw error('ABORT_NOT_CONFIRMED', 'releasing or aborting an operation requires explicit user confirmation');
    }
    const rejectedGuardUnknown = mutable.state === 'GUARD_BROADCAST_UNKNOWN' && mutable.guard.nodeRejected;
    if (
        mutable.state === 'DONE' ||
        mutable.state === 'ABORT' ||
        (mutable.state === 'GUARD_BROADCAST_UNKNOWN' && !rejectedGuardUnknown) ||
        mutable.state === 'SEND_BROADCAST_UNKNOWN' ||
        mutable.state === 'SEND_BROADCAST'
    ) {
        throw error('RELEASE_NOT_ALLOWED', `${mutable.state} cannot release or abort the original transaction path`);
    }
    const initialState = mutable.state;
    const { flight } = beginAsyncOperation(prepared, 'abort', initialState);
    try {
        const canRelease =
            !mutable.guardAccepted &&
            (initialState === 'PREPARED' || initialState === 'GUARD_FINALIZED' || rejectedGuardUnknown);
        const guardEvidence = mutable.guard.final ? assertFinalLegEvidence(prepared, 'guard') : undefined;
        if (canRelease && mutable.guard.nodeRejected && guardEvidence) {
            let verified = false;
            try {
                verified =
                    (await options.verifyNotAccepted?.({
                        operationId: prepared.operationId,
                        network: prepared.network,
                        txid: guardEvidence.txid,
                        raw: guardEvidence.raw,
                    })) === true;
            } catch {
                verified = false;
            }
            assertAsyncContinuation(prepared, flight, initialState);
            assertFinalLegEvidence(prepared, 'guard');
            if (!verified) {
                transition(prepared, 'GUARD_BROADCAST_UNKNOWN', 'guard');
                throw error(
                    'BROADCAST_NOT_ACCEPTED_UNPROVEN',
                    'a rejected broadcast requires pinned verifyNotAccepted=true before lease release',
                );
            }
        }
        if (canRelease && (mutable.guard.signed || mutable.guard.final)) {
            if (!options.journal) {
                throw error('JOURNAL_REQUIRED', 'signed artifacts must be journaled before abort release');
            }
            await options.journal({
                operationId: prepared.operationId,
                leg: 'guard',
                raw: guardEvidence?.raw,
                signedGuardHex: mutable.guard.signedHex,
            });
            assertAsyncContinuation(prepared, flight, initialState);
            if (guardEvidence) {
                assertFinalLegEvidence(prepared, 'guard');
            }
        }
        const current = assertAsyncContinuation(prepared, flight, initialState);
        const releaseStillAllowed =
            canRelease &&
            !current.guardAccepted &&
            (current.state === 'PREPARED' ||
                current.state === 'GUARD_FINALIZED' ||
                (current.state === 'GUARD_BROADCAST_UNKNOWN' && current.guard.nodeRejected));
        if (canRelease && !releaseStillAllowed) {
            throw error('RELEASE_NOT_ALLOWED', 'the operation changed while abort evidence was pending');
        }
        if (releaseStillAllowed) {
            current.registry.release(prepared.operationId);
        }
        transition(prepared, 'ABORT', null);
    } finally {
        endAsyncOperation(prepared, flight);
    }
}

export function releaseSingleSendLease(prepared: PreparedSingleSend, options: SingleSendAbortOptions): Promise<void> {
    return abortSingleSend(prepared, options);
}
