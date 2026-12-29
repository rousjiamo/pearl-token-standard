import { expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';
import * as pts from '@pearl/cat-sdk';
import { Psbt, Transaction } from '@scrypt-inc/bitcoinjs-lib';
import {
    bvmVerify,
    ChainProvider,
    ExtPsbt,
    Ripemd160,
    Signer,
    SignOptions,
    UTXO,
    UtxoProvider,
} from '@scrypt-inc/scrypt-ts-btc';
import {
    abortSingleSend,
    authorizeSingleSendSendSignature,
    broadcastSingleSendGuard,
    broadcastSingleSendSend,
    completeSingleSend,
    ClosedMinterCat20Meta,
    finalizeSingleSendGuard,
    finalizeSingleSendSend,
    CAT20Utxo,
    getDummyUtxo,
    getSequentialSingleSendState,
    InMemoryPendingInputLeaseRegistry,
    OpenMinterCat20Meta,
    prepareSingleSend,
    PreparedSingleSend,
    singleSend,
    singleSendBacktraceDigest,
    singleSendConstructionDigest,
    singleSendOutpoint,
    SingleSendEvent,
    SingleSendFreshEvidence,
    SingleSendFreshVerifier,
    SingleSendSignRequest,
    signSingleSendGuard,
    signSingleSendSend,
    toTokenAddress,
    waitForSingleSendGuardConfirmation,
} from '@pearl/cat-sdk';
import { loadAllArtifacts } from '../utils';
import { testSigner } from '../../../../tests/utils/testSigner';
import { testChainProvider } from '../../../../tests/utils/testProvider';
import { TestFTGenerater } from '../../../../tests/utils/testFTGenerater';

use(chaiAsPromised);

function deferred<T>() {
    let resolve!: (value: T | PromiseLike<T>) => void;
    let reject!: (reason: unknown) => void;
    const promise = new Promise<T>((resolvePromise, rejectPromise) => {
        resolve = resolvePromise;
        reject = rejectPromise;
    });
    return { promise, resolve, reject };
}

async function settle<T>(promise: Promise<T>) {
    try {
        return { status: 'fulfilled' as const, value: await promise };
    } catch (reason) {
        return { status: 'rejected' as const, reason };
    }
}

class RecordingSigner implements Signer {
    readonly calls: SingleSendSignRequest[][] = [];
    signImpl?: (reqs: { psbtHex: string; options?: SignOptions }[]) => Promise<string[]>;

    getAddress(): Promise<string> {
        return testSigner.getAddress();
    }

    getPublicKey(): Promise<string> {
        return testSigner.getPublicKey();
    }

    signPsbt(psbtHex: string, options?: SignOptions): Promise<string> {
        return testSigner.signPsbt(psbtHex, options);
    }

    signPsbts(reqs: { psbtHex: string; options: ReturnType<ExtPsbt['psbtOptions']> }[]): Promise<string[]> {
        this.calls.push(reqs);
        return this.signImpl ? this.signImpl(reqs) : testSigner.signPsbts(reqs);
    }
}

class RecordingChain implements ChainProvider {
    readonly broadcasts: string[] = [];
    readonly confirmationCalls: string[] = [];
    readonly confirmations = new Map<string, number>();
    broadcastImpl?: (raw: string) => Promise<string>;
    confirmationImpl?: (txId: string) => Promise<number>;

    getFeeRate(): Promise<number> {
        return testChainProvider.getFeeRate();
    }

    getRawTransaction(txId: string): Promise<string> {
        return testChainProvider.getRawTransaction(txId);
    }

    async getConfirmations(txId: string): Promise<number> {
        this.confirmationCalls.push(txId);
        return this.confirmationImpl ? this.confirmationImpl(txId) : this.confirmations.get(txId) ?? 1;
    }

    async broadcast(txHex: string): Promise<string> {
        this.broadcasts.push(txHex);
        return this.broadcastImpl ? this.broadcastImpl(txHex) : testChainProvider.broadcast(txHex);
    }
}

class RecordingUtxoProvider implements UtxoProvider {
    readonly spent: Array<{ txId: string; vout: number }> = [];
    readonly added: UTXO[] = [];

    constructor(private readonly utxos: UTXO[]) {}

    async getUtxos(): Promise<UTXO[]> {
        return this.utxos.map((utxo) => ({ ...utxo }));
    }

    markSpent(txId: string, vout: number): void {
        this.spent.push({ txId, vout });
    }

    addNewUTXO(utxo: UTXO): void {
        this.added.push(utxo);
    }
}

function verifier(mutate?: (evidence: SingleSendFreshEvidence) => void): SingleSendFreshVerifier {
    return {
        async verify(request) {
            const guardTx = Transaction.fromHex(request.guardFinalRawHex);
            const evidence: SingleSendFreshEvidence = {
                network: request.network,
                constructionDigest: singleSendConstructionDigest(request.constructionSummary),
                tokenInputs: request.inputSnapshot.tokenInputs.map((input) => ({
                    outpoint: singleSendOutpoint(input),
                    unspent: true,
                    script: input.script,
                    satoshis: input.satoshis,
                    ownerAddr: input.state.ownerAddr,
                    amount: input.state.amount,
                    backtraceDigest: singleSendBacktraceDigest(input.backtrace),
                })),
                guardCovenantOutput: {
                    outpoint: singleSendOutpoint(request.inputSnapshot.guardCovenantOutput),
                    unspent: true,
                    script: request.inputSnapshot.guardCovenantOutput.script,
                    satoshis: request.inputSnapshot.guardCovenantOutput.satoshis,
                },
                guardFeeChangeOutput: {
                    outpoint: singleSendOutpoint(request.inputSnapshot.guardFeeChangeOutput),
                    unspent: true,
                    script: request.inputSnapshot.guardFeeChangeOutput.script,
                    satoshis: request.inputSnapshot.guardFeeChangeOutput.satoshis,
                },
                guardFeeInputs: request.inputSnapshot.feeInputs.map((input) => ({
                    outpoint: singleSendOutpoint(input),
                    spentByTxId: guardTx.getId(),
                })),
                guardInputOutpoints: guardTx.ins.map((input) =>
                    singleSendOutpoint({
                        txId: Buffer.from(input.hash).reverse().toString('hex'),
                        outputIndex: input.index,
                    }),
                ),
                guardFinalRawHex: request.guardFinalRawHex,
                sendUnsignedTxHex: request.sendUnsignedTxHex,
            };
            mutate?.(evidence);
            return evidence;
        },
    };
}

function pausedVerifier(
    gate: { promise: Promise<void> },
    entered: { resolve: () => void },
    onVerify?: () => void,
): SingleSendFreshVerifier {
    const base = verifier();
    return {
        async verify(request) {
            const evidence = await base.verify(request);
            entered.resolve();
            onVerify?.();
            await gate.promise;
            return evidence;
        },
    };
}

describe('sequential CAT20 singleSend', () => {
    let address: string;
    let receiver: Ripemd160;
    let change: Ripemd160;
    let generater: TestFTGenerater;
    const tokens: CAT20Utxo[] = [];
    let operationCounter = 0;

    before(async () => {
        loadAllArtifacts();
        address = await testSigner.getAddress();
        receiver = Ripemd160(toTokenAddress(address));
        change = Ripemd160(toTokenAddress(address));
        const metadata: ClosedMinterCat20Meta & OpenMinterCat20Meta = {
            name: 'sequential',
            symbol: 'SEQ',
            decimals: 2,
            max: 21000000n,
            limit: 1000n,
            premine: 3150000n,
            preminerAddr: Ripemd160(toTokenAddress(address)),
            minterMd5: '',
        };
        generater = await TestFTGenerater.init(metadata);
        for (let index = 0; index < 4; index += 1) {
            tokens.push(await generater.mintTokenToAddr(address, 1000n + BigInt(index)));
        }
    });

    async function nextToken(): Promise<CAT20Utxo> {
        const token = tokens.shift();
        return token ?? generater.mintTokenToAddr(address, 1000n + BigInt(operationCounter));
    }

    async function operation(token?: CAT20Utxo, feeUtxo?: UTXO) {
        const signer = new RecordingSigner();
        const chain = new RecordingChain();
        const fee = feeUtxo ?? getDummyUtxo(address, 100000000);
        const utxoProvider = new RecordingUtxoProvider([fee]);
        const leaseRegistry = new InMemoryPendingInputLeaseRegistry();
        leaseRegistry.markReconciled();
        const events: SingleSendEvent[] = [];
        const input = token ?? (await nextToken());
        const operationId = `operation-${operationCounter++}`;
        const prepared = await prepareSingleSend(
            signer,
            utxoProvider,
            chain,
            generater.deployInfo.minterAddr,
            [input],
            [{ address: receiver, amount: 2n }],
            change,
            1,
            {
                operationId,
                network: 'pearl-testnet',
                leaseRegistry,
                onEvent: (event) => events.push(event),
            },
        );
        return { signer, chain, fee, utxoProvider, leaseRegistry, events, input, prepared, operationId };
    }

    async function confirmGuard(prepared: PreparedSingleSend) {
        const signedGuard = await signSingleSendGuard(prepared);
        const guard = finalizeSingleSendGuard(prepared, signedGuard);
        await broadcastSingleSendGuard(prepared);
        await waitForSingleSendGuardConfirmation(prepared);
        return guard;
    }

    it('signs guard then send once, verifies every input and completes with independent txids', async () => {
        const op = await operation();
        const { prepared } = op;
        expect(prepared.guardPsbt).to.equal(prepared.originalGuardPsbt);
        expect(prepared.sendPsbt).to.equal(prepared.originalSendPsbt);
        expect(prepared.guardRequestDigest).to.have.length(64);
        expect(prepared.sendRequestDigest).to.have.length(64);
        expect(prepared.inputSnapshot.tokenInputs).to.have.length(1);
        expect(prepared.inputSnapshot.feeInputs).to.have.length(1);

        const guard = await confirmGuard(prepared);
        const signedSend = await signSingleSendSend(prepared, verifier());
        const send = await finalizeSingleSendSend(prepared, signedSend, verifier());

        for (let index = 0; index < guard.psbt.inputCount; index += 1) {
            expect(bvmVerify(guard.psbt, index), `guard input ${index}`).to.equal(true);
        }
        for (let index = 0; index < send.psbt.inputCount; index += 1) {
            expect(bvmVerify(send.psbt, index), `send input ${index}`).to.equal(true);
        }
        expect(send.psbt.getInputCovernant(0)).not.to.equal(undefined);
        const finalizedSigRequests = send.psbt.psbtOptions()?.toSignInputs ?? [];
        for (const request of prepared.sendRequest.options?.toSignInputs ?? []) {
            expect(finalizedSigRequests).to.deep.include(request);
        }
        expect(new Set(finalizedSigRequests.map((request) => JSON.stringify(request))).size).to.equal(
            prepared.sendRequest.options?.toSignInputs.length,
        );

        await broadcastSingleSendSend(prepared, verifier());
        expect(op.utxoProvider.added).to.have.length(0);
        let journalCount = 0;
        const result = await completeSingleSend(prepared, async () => {
            journalCount += 1;
        });

        expect(journalCount).to.equal(1);
        expect(op.signer.calls.map((call) => call.map((request) => request.psbtHex))).to.deep.equal([
            [prepared.guardRequest.psbtHex],
            [prepared.sendRequest.psbtHex],
        ]);
        expect(op.chain.broadcasts).to.deep.equal([guard.raw, send.raw]);
        expect(Transaction.fromHex(guard.raw).getId()).to.equal(guard.txid);
        expect(Transaction.fromHex(send.raw).getId()).to.equal(send.txid);
        expect(send.txid).not.to.equal(guard.txid);
        expect(result.sendTxId).to.equal(send.txid);
        expect(result.guardTxId).to.equal(guard.txid);
        expect(result.newFTUtxos).to.have.length(2);
        expect(result.newFTUtxos[0].state.amount).to.equal(2n);
        expect(result.changeTokenOutputIndex).to.equal(2);
        expect(op.utxoProvider.added).to.have.length(1);
        expect(op.leaseRegistry.get(op.operationId)).to.equal(undefined);
        expect(getSequentialSingleSendState(prepared)).to.equal('DONE');

        const eventNames = op.events.map((event) => event.event);
        expect(eventNames.indexOf('GUARD_CONFIRMED')).to.be.lessThan(eventNames.indexOf('SEND_APPROVAL'));
        expect(op.events.map((event) => event.seq)).to.deep.equal(
            Array.from({ length: op.events.length }, (_, index) => index + 1),
        );
        for (let index = 1; index < op.events.length; index += 1) {
            expect(op.events[index].monotonicMs).to.be.at.least(op.events[index - 1].monotonicMs);
        }
    });

    it('prepares byte-identical requests to the legacy constructor', async () => {
        const input = await nextToken();
        const fee = getDummyUtxo(address, 100000000);
        const legacySigner = new RecordingSigner();
        const legacyUtxos = new RecordingUtxoProvider([fee]);
        const legacyChain = new RecordingChain();
        const legacy = await singleSend(
            legacySigner,
            legacyUtxos,
            legacyChain,
            generater.deployInfo.minterAddr,
            [input],
            [{ address: receiver, amount: 2n }],
            change,
            1,
        );
        expect(legacySigner.calls).to.have.length(1);
        expect(legacySigner.calls[0]).to.have.length(2);

        const op = await operation(input, fee);
        expect(op.prepared.guardRequest).to.deep.equal(legacySigner.calls[0][0]);
        expect(op.prepared.sendRequest).to.deep.equal(legacySigner.calls[0][1]);
        expect(op.prepared.guardTxId).to.equal(legacy.guardTxId);
        expect(op.prepared.sendTxId).to.equal(legacy.sendTxId);
    });

    it('atomically rejects overlapping prepares, is idempotent and enforces restart reconciliation', async () => {
        const firstToken = await nextToken();
        const secondToken = await nextToken();
        const fee = getDummyUtxo(address, 100000000);
        const leaseRegistry = new InMemoryPendingInputLeaseRegistry();
        leaseRegistry.markReconciled();
        const signer = new RecordingSigner();
        const chain = new RecordingChain();
        const utxos = new RecordingUtxoProvider([fee]);
        const makePrepare = (token: CAT20Utxo, operationId: string) =>
            prepareSingleSend(
                signer,
                utxos,
                chain,
                generater.deployInfo.minterAddr,
                [token],
                [{ address: receiver, amount: 2n }],
                change,
                1,
                { operationId, network: 'pearl-testnet', leaseRegistry },
            );
        const results = await Promise.allSettled([
            makePrepare(firstToken, 'overlap-a'),
            makePrepare(secondToken, 'overlap-b'),
        ]);
        expect(results.filter((result) => result.status === 'fulfilled')).to.have.length(1);
        const rejected = results.find((result) => result.status === 'rejected') as PromiseRejectedResult;
        expect(String(rejected.reason)).to.include('INPUT_LEASE_CONFLICT');
        expect(signer.calls).to.have.length(0);
        expect(chain.broadcasts).to.have.length(0);

        const idempotentRegistry = new InMemoryPendingInputLeaseRegistry();
        idempotentRegistry.markReconciled();
        const idempotentOptions = {
            operationId: 'idempotent',
            network: 'pearl-testnet' as const,
            leaseRegistry: idempotentRegistry,
        };
        const firstFlight = prepareSingleSend(
            signer,
            new RecordingUtxoProvider([getDummyUtxo(address, 100000000)]),
            chain,
            generater.deployInfo.minterAddr,
            [firstToken],
            [{ address: receiver, amount: 2n }],
            change,
            1,
            idempotentOptions,
        );
        const secondFlight = prepareSingleSend(
            signer,
            new RecordingUtxoProvider([getDummyUtxo(address, 100000000)]),
            chain,
            generater.deployInfo.minterAddr,
            [secondToken],
            [{ address: receiver, amount: 3n }],
            change,
            2,
            idempotentOptions,
        );
        expect(secondFlight).to.equal(firstFlight);
        const prepared = await firstFlight;
        expect(await secondFlight).to.equal(prepared);
        expect(idempotentRegistry.snapshot()).to.have.length(1);
        await abortSingleSend(prepared, { userConfirmed: true });
        expect(idempotentRegistry.get('idempotent')).to.equal(undefined);

        const restarted = new InMemoryPendingInputLeaseRegistry();
        await expect(makePrepare(secondToken, 'restart-blocked')).to.be.rejectedWith('INPUT_LEASE_CONFLICT');
        const emptyRestart = new InMemoryPendingInputLeaseRegistry();
        await expect(
            prepareSingleSend(
                signer,
                utxos,
                chain,
                generater.deployInfo.minterAddr,
                [secondToken],
                [{ address: receiver, amount: 2n }],
                change,
                1,
                { operationId: 'restart', network: 'pearl-testnet', leaseRegistry: emptyRestart },
            ),
        ).to.be.rejectedWith('LEASE_REGISTRY_NOT_RECONCILED');
        expect(restarted.isReconciled()).to.equal(false);
        expect(signer.calls).to.have.length(0);
        expect(chain.broadcasts).to.have.length(0);
    });

    it('rejects cross-prepared, swapped and repeated artifacts without send effects at zero confirmations', async () => {
        const a = await operation();
        const b = await operation();
        const signedGuardA = await signSingleSendGuard(a.prepared);
        const signedGuardB = await signSingleSendGuard(b.prepared);
        expect(() => finalizeSingleSendGuard(a.prepared, signedGuardB)).to.throw('SIGNED_PSBT_MISMATCH');
        const guardA = finalizeSingleSendGuard(a.prepared, signedGuardA);
        expect(() => finalizeSingleSendGuard(a.prepared, signedGuardA)).to.throw('INVALID_STATE');
        await broadcastSingleSendGuard(a.prepared);
        a.chain.confirmations.set(a.prepared.guardTxId, 0);
        const pending = await waitForSingleSendGuardConfirmation(a.prepared, {
            timeoutMs: 5,
            pollIntervalMs: 1,
        });
        expect(pending.confirmations).to.equal(0);
        await expect(signSingleSendSend(a.prepared, verifier())).to.be.rejectedWith('INVALID_STATE');
        expect(a.signer.calls).to.have.length(1);
        expect(a.chain.broadcasts).to.deep.equal([guardA.raw]);

        a.chain.confirmations.set(a.prepared.guardTxId, 1);
        await waitForSingleSendGuardConfirmation(a.prepared);
        const signedSendA = await signSingleSendSend(a.prepared, verifier());
        await expect(finalizeSingleSendSend(a.prepared, signedGuardA, verifier())).to.be.rejectedWith(
            'SIGNED_PSBT_MISMATCH',
        );
        expect(() => finalizeSingleSendGuard(b.prepared, signedSendA)).to.throw('SIGNED_PSBT_MISMATCH');
        await expect(finalizeSingleSendSend(b.prepared, signedSendA, verifier())).to.be.rejectedWith('INVALID_STATE');
        const sendA = await finalizeSingleSendSend(a.prepared, signedSendA, verifier());
        await expect(finalizeSingleSendSend(a.prepared, signedSendA, verifier())).to.be.rejectedWith('INVALID_STATE');
        expect(sendA.psbt).to.equal(a.prepared.originalSendPsbt);

        await abortSingleSend(a.prepared, { userConfirmed: true });
        expect(a.leaseRegistry.get(a.operationId)).not.to.equal(undefined);
        expect(a.chain.broadcasts).to.deep.equal([guardA.raw]);
        await expect(abortSingleSend(b.prepared, { userConfirmed: true })).to.be.rejectedWith('JOURNAL_REQUIRED');
        let journaled = 0;
        await abortSingleSend(b.prepared, {
            userConfirmed: true,
            journal: async () => {
                journaled += 1;
            },
        });
        expect(journaled).to.equal(1);
        expect(b.leaseRegistry.get(b.operationId)).to.equal(undefined);
        expect(b.chain.broadcasts).to.have.length(0);
    });

    it('requires SDK-produced signatures and rechecks fresh after preview authorization', async () => {
        const op = await operation();
        const [externalGuard] = await testSigner.signPsbts([op.prepared.guardRequest]);
        expect(() => finalizeSingleSendGuard(op.prepared, externalGuard)).to.throw('SIGNATURE_NOT_AUTHORIZED');

        const signedGuard = await signSingleSendGuard(op.prepared);
        const guard = finalizeSingleSendGuard(op.prepared, signedGuard);
        await broadcastSingleSendGuard(op.prepared);
        await waitForSingleSendGuardConfirmation(op.prepared);
        await authorizeSingleSendSendSignature(op.prepared, verifier());

        const [externalSend] = await testSigner.signPsbts([op.prepared.sendRequest]);
        await expect(finalizeSingleSendSend(op.prepared, externalSend, verifier())).to.be.rejectedWith(
            'SIGNATURE_NOT_AUTHORIZED',
        );
        expect(op.signer.calls).to.have.length(1);

        op.chain.confirmations.set(op.prepared.guardTxId, 0);
        await expect(signSingleSendSend(op.prepared, verifier())).to.be.rejectedWith('GUARD_NOT_CONFIRMED');
        expect(op.signer.calls).to.have.length(1);
        expect(op.chain.broadcasts).to.deep.equal([guard.raw]);
        expect(getSequentialSingleSendState(op.prepared)).to.equal('ABORT');
        expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
    });

    it('keeps timeout and explicit abort guard-only with a retained lease', async () => {
        const op = await operation();
        const signedGuard = await signSingleSendGuard(op.prepared);
        const guard = finalizeSingleSendGuard(op.prepared, signedGuard);
        await broadcastSingleSendGuard(op.prepared);
        op.chain.confirmations.set(op.prepared.guardTxId, 0);
        const controller = new AbortController();
        controller.abort();
        const pending = await waitForSingleSendGuardConfirmation(op.prepared, {
            timeoutMs: 1000,
            signal: controller.signal,
        });
        expect(pending.confirmations).to.equal(0);
        await expect(signSingleSendSend(op.prepared, verifier())).to.be.rejectedWith('INVALID_STATE');
        await abortSingleSend(op.prepared, { userConfirmed: true });
        expect(getSequentialSingleSendState(op.prepared)).to.equal('ABORT');
        expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
        expect(op.signer.calls).to.have.length(1);
        expect(op.chain.broadcasts).to.deep.equal([guard.raw]);
        expect(op.utxoProvider.added).to.have.length(0);
    });

    it('keeps derived guard outpoints outside prepare leases and binds their signed artifacts to context', async () => {
        const first = await operation();
        const n1Fee: UTXO = {
            ...first.prepared.inputSnapshot.guardFeeChangeOutput,
            satoshis: 100000000,
        };
        const n1Registry = first.leaseRegistry;
        const n1Signer = new RecordingSigner();
        const n1Chain = new RecordingChain();
        const n1Prepared = await prepareSingleSend(
            n1Signer,
            new RecordingUtxoProvider([n1Fee]),
            n1Chain,
            generater.deployInfo.minterAddr,
            [await nextToken()],
            [{ address: receiver, amount: 2n }],
            change,
            1,
            { operationId: 'n1', network: 'pearl-testnet', leaseRegistry: n1Registry },
        );
        expect(first.prepared.lease.inputOutpoints).not.to.include(`${first.prepared.guardTxId}:2`);
        expect(n1Registry.snapshot()).to.have.length(2);
        const signedFirstGuard = await signSingleSendGuard(first.prepared);
        expect(() => finalizeSingleSendGuard(n1Prepared, signedFirstGuard)).to.throw('SIGNED_PSBT_MISMATCH');
        expect(n1Signer.calls).to.have.length(0);
        expect(n1Chain.broadcasts).to.have.length(0);
        await abortSingleSend(n1Prepared, { userConfirmed: true });

        const rollbackRegistry = new InMemoryPendingInputLeaseRegistry();
        rollbackRegistry.markReconciled();
        await expect(
            prepareSingleSend(
                new RecordingSigner(),
                new RecordingUtxoProvider([getDummyUtxo(address, 100000000)]),
                new RecordingChain(),
                generater.deployInfo.minterAddr,
                [await nextToken()],
                [{ address: receiver, amount: 2n }],
                change,
                1,
                {
                    operationId: 'rollback',
                    network: 'pearl-testnet',
                    leaseRegistry: rollbackRegistry,
                    onEvent: () => {
                        throw new Error('prepare failed after acquire');
                    },
                },
            ),
        ).to.be.rejectedWith('prepare failed after acquire');
        expect(rollbackRegistry.snapshot()).to.have.length(0);

        const disjointRegistry = new InMemoryPendingInputLeaseRegistry();
        disjointRegistry.markReconciled();
        const disjointTokenA = await nextToken();
        const disjointTokenB = await nextToken();
        const disjointSigner = new RecordingSigner();
        const disjointChain = new RecordingChain();
        const disjointPrepare = (token: CAT20Utxo, operationId: string) =>
            prepareSingleSend(
                disjointSigner,
                new RecordingUtxoProvider([getDummyUtxo(address, 100000000)]),
                disjointChain,
                generater.deployInfo.minterAddr,
                [token],
                [{ address: receiver, amount: 2n }],
                change,
                1,
                { operationId, network: 'pearl-testnet', leaseRegistry: disjointRegistry },
            );
        const disjoint = await Promise.all([
            disjointPrepare(disjointTokenA, 'disjoint-a'),
            disjointPrepare(disjointTokenB, 'disjoint-b'),
        ]);
        expect(disjointRegistry.snapshot()).to.have.length(2);
        expect(disjointSigner.calls).to.have.length(0);
        await abortSingleSend(first.prepared, { userConfirmed: true, journal: async () => undefined });
        await Promise.all(disjoint.map((prepared) => abortSingleSend(prepared, { userConfirmed: true })));

        const restored = new InMemoryPendingInputLeaseRegistry();
        restored.restore([first.prepared.lease]);
        restored.markReconciled();
        await expect(
            prepareSingleSend(
                new RecordingSigner(),
                new RecordingUtxoProvider([getDummyUtxo(address, 100000000)]),
                new RecordingChain(),
                generater.deployInfo.minterAddr,
                [first.input],
                [{ address: receiver, amount: 2n }],
                change,
                1,
                { operationId: first.operationId, network: 'pearl-testnet', leaseRegistry: restored },
            ),
        ).to.be.rejectedWith('PREPARED_CONTEXT_UNAVAILABLE');
    });

    it('requires pinned non-acceptance proof after rejection and recovers an accepted UNKNOWN without rebroadcast', async () => {
        const rejected = await operation();
        const rejectedSigned = await signSingleSendGuard(rejected.prepared);
        const rejectedGuard = finalizeSingleSendGuard(rejected.prepared, rejectedSigned);
        rejected.chain.broadcastImpl = async () => {
            throw new Error('node rejected');
        };
        await expect(
            broadcastSingleSendGuard(rejected.prepared, { onError: () => 'node-rejected' }),
        ).to.be.rejectedWith('BROADCAST_NODE_REJECTED');
        await expect(
            abortSingleSend(rejected.prepared, {
                userConfirmed: true,
                verifyNotAccepted: async () => false,
            }),
        ).to.be.rejectedWith('BROADCAST_NOT_ACCEPTED_UNPROVEN');
        expect(rejected.leaseRegistry.get(rejected.operationId)).not.to.equal(undefined);
        let journalCount = 0;
        await abortSingleSend(rejected.prepared, {
            userConfirmed: true,
            journal: async () => {
                journalCount += 1;
            },
            verifyNotAccepted: async (evidence) => evidence.txid === rejectedGuard.txid,
        });
        expect(journalCount).to.equal(1);
        expect(rejected.leaseRegistry.get(rejected.operationId)).to.equal(undefined);
        expect(rejected.chain.broadcasts).to.have.length(1);

        const unknown = await operation();
        const unknownSigned = await signSingleSendGuard(unknown.prepared);
        const unknownGuard = finalizeSingleSendGuard(unknown.prepared, unknownSigned);
        unknown.chain.broadcastImpl = async (raw) => {
            await testChainProvider.broadcast(raw);
            throw new Error('accepted but connection dropped');
        };
        await expect(broadcastSingleSendGuard(unknown.prepared)).to.be.rejectedWith('BROADCAST_UNKNOWN');
        expect(getSequentialSingleSendState(unknown.prepared)).to.equal('GUARD_BROADCAST_UNKNOWN');
        await expect(broadcastSingleSendGuard(unknown.prepared)).to.be.rejectedWith('INVALID_STATE');
        await waitForSingleSendGuardConfirmation(unknown.prepared);
        expect(getSequentialSingleSendState(unknown.prepared)).to.equal('GUARD_CONFIRMED');
        expect(unknown.chain.broadcasts).to.deep.equal([unknownGuard.raw]);
        await signSingleSendSend(unknown.prepared, verifier());
        expect(unknown.signer.calls).to.have.length(2);
        await abortSingleSend(unknown.prepared, { userConfirmed: true });
        expect(unknown.leaseRegistry.get(unknown.operationId)).not.to.equal(undefined);
    });

    it('fails closed on wrong send txid without publishing a spendable change output', async () => {
        const op = await operation();
        await confirmGuard(op.prepared);
        const signedSend = await signSingleSendSend(op.prepared, verifier());
        const send = await finalizeSingleSendSend(op.prepared, signedSend, verifier());
        op.chain.broadcastImpl = async () => '00'.repeat(32);
        await expect(broadcastSingleSendSend(op.prepared, verifier())).to.be.rejectedWith('BROADCAST_TXID_MISMATCH');
        expect(getSequentialSingleSendState(op.prepared)).to.equal('SEND_BROADCAST_UNKNOWN');
        expect(op.utxoProvider.added).to.have.length(0);
        expect(op.chain.broadcasts).to.have.length(2);
        expect(op.chain.broadcasts[1]).to.equal(send.raw);
        await expect(broadcastSingleSendSend(op.prepared, verifier())).to.be.rejectedWith('INVALID_STATE');
        await expect(completeSingleSend(op.prepared, async () => undefined)).to.be.rejectedWith('INVALID_STATE');
        expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
        expect(op.chain.broadcasts).to.have.length(2);
    });

    const freshMutations: Array<{ name: string; mutate: (evidence: SingleSendFreshEvidence) => void }> = [
        {
            name: 'spent original CAT20 input',
            mutate: (evidence) => {
                evidence.tokenInputs[0].unspent = false;
            },
        },
        {
            name: 'CAT20 owner drift',
            mutate: (evidence) => {
                evidence.tokenInputs[0].ownerAddr = '00'.repeat(20);
            },
        },
        {
            name: 'backtrace drift',
            mutate: (evidence) => {
                evidence.tokenInputs[0].backtraceDigest = '00'.repeat(32);
            },
        },
        {
            name: 'network/fee/change construction drift',
            mutate: (evidence) => {
                evidence.constructionDigest = '00'.repeat(32);
            },
        },
        {
            name: 'guard covenant script drift',
            mutate: (evidence) => {
                evidence.guardCovenantOutput.script = '00'.repeat(34);
            },
        },
        {
            name: 'guard covenant index drift',
            mutate: (evidence) => {
                evidence.guardCovenantOutput.outpoint = `${'11'.repeat(32)}:3`;
            },
        },
        {
            name: 'guard fee-change amount drift',
            mutate: (evidence) => {
                evidence.guardFeeChangeOutput.satoshis += 1;
            },
        },
        {
            name: 'wrong spender of original guard fee',
            mutate: (evidence) => {
                evidence.guardFeeInputs[0].spentByTxId = '11'.repeat(32);
            },
        },
    ];

    for (const mutation of freshMutations) {
        it(`aborts before send approval on ${mutation.name}`, async () => {
            const op = await operation();
            await confirmGuard(op.prepared);
            await expect(authorizeSingleSendSendSignature(op.prepared, verifier(mutation.mutate))).to.be.rejectedWith(
                'FRESH_VERIFICATION_FAILED',
            );
            expect(getSequentialSingleSendState(op.prepared)).to.equal('ABORT');
            expect(op.signer.calls).to.have.length(1);
            expect(op.chain.broadcasts).to.have.length(1);
            expect(op.events.some((event) => event.event === 'SEND_APPROVAL')).to.equal(false);
            expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
            expect(op.utxoProvider.added).to.have.length(0);
        });
    }

    it('revokes send signing on confirmation reorg', async () => {
        const op = await operation();
        await confirmGuard(op.prepared);
        op.chain.confirmations.set(op.prepared.guardTxId, 0);
        await expect(signSingleSendSend(op.prepared, verifier())).to.be.rejectedWith('GUARD_NOT_CONFIRMED');
        expect(getSequentialSingleSendState(op.prepared)).to.equal('ABORT');
        expect(op.signer.calls).to.have.length(1);
        expect(op.chain.broadcasts).to.have.length(1);
        expect(op.events.some((event) => event.event === 'SEND_APPROVAL')).to.equal(false);
        expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
    });

    it('rejects metadata-losing clones and rechecks fresh evidence at send broadcast', async () => {
        const op = await operation();
        await confirmGuard(op.prepared);
        const signedSend = await signSingleSendSend(op.prepared, verifier());
        const clone = ExtPsbt.fromHex(op.prepared.sendRequest.psbtHex);
        expect(clone.getInputCovernant(0)).to.equal(undefined);
        clone.combine(Psbt.fromHex(signedSend)).finalizeAllInputs();
        expect(bvmVerify(clone, 0)).to.not.equal(true);
        const send = await finalizeSingleSendSend(op.prepared, signedSend, verifier());
        for (let index = 0; index < send.psbt.inputCount; index += 1) {
            expect(bvmVerify(send.psbt, index)).to.equal(true);
        }
        await expect(
            broadcastSingleSendSend(
                op.prepared,
                verifier((evidence) => {
                    evidence.guardFeeChangeOutput.satoshis += 1;
                }),
            ),
        ).to.be.rejectedWith('FRESH_VERIFICATION_FAILED');
        expect(getSequentialSingleSendState(op.prepared)).to.equal('ABORT');
        expect(op.chain.broadcasts).to.have.length(1);
        expect(op.utxoProvider.added).to.have.length(0);
        expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
    });

    it('rejects prevout, locktime, output metadata and extra signature mutations before consuming the original', async () => {
        const op = await operation();
        const signedGuard = await signSingleSendGuard(op.prepared);

        const extraSignature = Psbt.fromHex(signedGuard);
        extraSignature.updateInput(0, {
            tapScriptSig: [
                {
                    pubkey: new Uint8Array(32).fill(1),
                    leafHash: new Uint8Array(32).fill(2),
                    signature: new Uint8Array(64).fill(3),
                },
            ],
        });
        expect(() => finalizeSingleSendGuard(op.prepared, extraSignature.toHex())).to.throw('SIGNED_PSBT_MISMATCH');

        const wrongPrevout = Psbt.fromHex(signedGuard);
        const witnessUtxo = wrongPrevout.data.inputs[0].witnessUtxo!;
        wrongPrevout.data.inputs[0].witnessUtxo = {
            script: witnessUtxo.script,
            value: witnessUtxo.value + 1n,
        };
        expect(() => finalizeSingleSendGuard(op.prepared, wrongPrevout.toHex())).to.throw('SIGNED_PSBT_MISMATCH');

        const wrongLocktime = Psbt.fromHex(signedGuard);
        const unsigned = wrongLocktime.data.globalMap.unsignedTx as unknown as {
            tx: { locktime: number };
        };
        unsigned.tx.locktime = 1;
        expect(() => finalizeSingleSendGuard(op.prepared, wrongLocktime.toHex())).to.throw('SIGNED_PSBT_MISMATCH');

        const wrongOutputMetadata = Psbt.fromHex(signedGuard);
        wrongOutputMetadata.data.addUnknownKeyValToOutput(0, {
            key: new Uint8Array([250]),
            value: new Uint8Array([1]),
        });
        expect(() => finalizeSingleSendGuard(op.prepared, wrongOutputMetadata.toHex())).to.throw(
            'SIGNED_PSBT_MISMATCH',
        );
        const guard = finalizeSingleSendGuard(op.prepared, signedGuard);
        expect(guard.psbt).to.equal(op.prepared.originalGuardPsbt);
        expect(getSequentialSingleSendState(op.prepared)).to.equal('GUARD_FINALIZED');

        const invalidResult = await operation();
        const valid = await testSigner.signPsbts([invalidResult.prepared.guardRequest]);
        invalidResult.signer.signPsbts = async () => [valid[0], valid[0]];
        await expect(signSingleSendGuard(invalidResult.prepared)).to.be.rejectedWith('INVALID_SIGNATURE_RESULT');
        expect(getSequentialSingleSendState(invalidResult.prepared)).to.equal('PREPARED');
        expect(invalidResult.chain.broadcasts).to.have.length(0);
        await abortSingleSend(invalidResult.prepared, { userConfirmed: true });
    });

    it('allows an explicit pre-broadcast rejection to retry only the same finalized guard raw', async () => {
        const op = await operation();
        const signedGuard = await signSingleSendGuard(op.prepared);
        const guard = finalizeSingleSendGuard(op.prepared, signedGuard);
        op.chain.broadcastImpl = async () => {
            throw new Error('user rejected before send');
        };
        await expect(broadcastSingleSendGuard(op.prepared, { onError: () => 'user-rejected' })).to.be.rejectedWith(
            'BROADCAST_USER_REJECTED',
        );
        expect(getSequentialSingleSendState(op.prepared)).to.equal('GUARD_FINALIZED');
        op.chain.broadcastImpl = undefined;
        const accepted = await broadcastSingleSendGuard(op.prepared);
        expect(accepted.raw).to.equal(guard.raw);
        expect(accepted.broadcastRaw).to.equal(guard.raw);
        expect(op.chain.broadcasts).to.deep.equal([guard.raw, guard.raw]);
        expect(op.signer.calls).to.have.length(1);
    });

    describe('deferred async interleavings', () => {
        it('rejects abort during guard broadcast without journal, release or ABORT resurrection', async () => {
            const op = await operation();
            const signedGuard = await signSingleSendGuard(op.prepared);
            const guard = finalizeSingleSendGuard(op.prepared, signedGuard);
            const gate = deferred<string>();
            const entered = deferred<void>();
            op.chain.broadcastImpl = () => {
                entered.resolve();
                return gate.promise;
            };
            const broadcastResult = settle(broadcastSingleSendGuard(op.prepared));
            await entered.promise;
            let abortJournal = 0;
            const abortResult = await settle(
                abortSingleSend(op.prepared, {
                    userConfirmed: true,
                    journal: async () => {
                        abortJournal += 1;
                    },
                }),
            );
            gate.resolve(guard.txid);
            const accepted = await broadcastResult;

            expect(abortResult.status).to.equal('rejected');
            expect(String(abortResult.reason)).to.include('ASYNC_OPERATION_IN_FLIGHT');
            expect(accepted.status).to.equal('fulfilled');
            expect(abortJournal).to.equal(0);
            expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
            expect(getSequentialSingleSendState(op.prepared)).to.equal('GUARD_BROADCAST');
            expect(op.chain.broadcasts).to.deep.equal([guard.raw]);
            expect(op.signer.calls).to.have.length(1);
        });

        it('allows only one send approval and keyring call across concurrent send signing', async () => {
            const op = await operation();
            await confirmGuard(op.prepared);
            const gate = deferred<void>();
            const entered = deferred<void>();
            const first = settle(signSingleSendSend(op.prepared, pausedVerifier(gate, entered)));
            await entered.promise;
            const second = settle(signSingleSendSend(op.prepared, verifier()));
            gate.resolve();
            const [firstResult, secondResult] = await Promise.all([first, second]);

            expect(firstResult.status).to.equal('fulfilled');
            expect(secondResult.status).to.equal('rejected');
            expect(String(secondResult.reason)).to.include('ASYNC_OPERATION_IN_FLIGHT');
            expect(op.events.filter((event) => event.event === 'SEND_APPROVAL')).to.have.length(1);
            expect(op.signer.calls.map((call) => call[0].psbtHex)).to.deep.equal([
                op.prepared.guardRequest.psbtHex,
                op.prepared.sendRequest.psbtHex,
            ]);
            expect(op.chain.broadcasts).to.have.length(1);
            expect(getSequentialSingleSendState(op.prepared)).to.equal('GUARD_CONFIRMED');
            expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
        });

        it('constructs and leases only from prepare-time frozen CAT20 and receiver inputs', async () => {
            const input = await nextToken();
            const originalTxId = input.txId;
            const originalAmount = input.state.amount;
            const originalStateHashes = [...input.txoStateHashes];
            const originalOutpoint = singleSendOutpoint(input);
            const inputs = [input];
            const receivers = [{ address: receiver, amount: 2n }];
            const signer = new RecordingSigner();
            const chain = new RecordingChain();
            const leaseRegistry = new InMemoryPendingInputLeaseRegistry();
            leaseRegistry.markReconciled();
            const publicKey = deferred<string>();
            signer.getPublicKey = () => publicKey.promise;
            const pending = prepareSingleSend(
                signer,
                new RecordingUtxoProvider([getDummyUtxo(address, 100000000)]),
                chain,
                generater.deployInfo.minterAddr,
                inputs,
                receivers,
                change,
                1,
                { operationId: 'mutable-prepare', network: 'pearl-testnet', leaseRegistry },
            );
            input.txId = '11'.repeat(32);
            input.state.amount = 1n;
            input.txoStateHashes[0] = '00'.repeat(32);
            receivers[0].amount = 999n;
            publicKey.resolve(await testSigner.getPublicKey());
            const prepared = await pending;

            expect(prepared.inputSnapshot.tokenInputs[0].txId).to.equal(originalTxId);
            expect(prepared.inputSnapshot.tokenInputs[0].state.amount).to.equal(originalAmount);
            expect(prepared.inputSnapshot.tokenInputs[0].txoStateHashes).to.deep.equal(originalStateHashes);
            expect(prepared.constructionSummary.receivers[0].amount).to.equal(2n);
            expect(prepared.lease.inputOutpoints).to.include(originalOutpoint);
            expect(prepared.sendPsbt.getStatefulInputUtxo(0)?.txId).to.equal(originalTxId);
            expect((prepared.sendPsbt.getStatefulInputUtxo(0) as any)?.state?.amount).to.equal(originalAmount);
            expect(signer.calls).to.have.length(0);
            expect(chain.broadcasts).to.have.length(0);
        });

        it('does not authorize send when fresh is pending across abort and reorg', async () => {
            const op = await operation();
            await confirmGuard(op.prepared);
            const gate = deferred<void>();
            const entered = deferred<void>();
            const authorization = settle(authorizeSingleSendSendSignature(op.prepared, pausedVerifier(gate, entered)));
            await entered.promise;
            let abortJournal = 0;
            const abortResult = await settle(
                abortSingleSend(op.prepared, {
                    userConfirmed: true,
                    journal: async () => {
                        abortJournal += 1;
                    },
                }),
            );
            op.chain.confirmations.set(op.prepared.guardTxId, 0);
            gate.resolve();
            const authorizationResult = await authorization;

            expect(abortResult.status).to.equal('rejected');
            expect(String(abortResult.reason)).to.include('ASYNC_OPERATION_IN_FLIGHT');
            expect(authorizationResult.status).to.equal('rejected');
            expect(String(authorizationResult.reason)).to.include('GUARD_NOT_CONFIRMED');
            expect(abortJournal).to.equal(0);
            expect(op.events.some((event) => event.event === 'SEND_APPROVAL')).to.equal(false);
            expect(op.signer.calls).to.have.length(1);
            expect(op.prepared.sendPsbt.isFinalized).to.equal(false);
            expect(op.chain.broadcasts).to.have.length(1);
            expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
            expect(getSequentialSingleSendState(op.prepared)).to.equal('ABORT');
        });

        it('does not combine send when finalization fresh is pending across abort and reorg', async () => {
            const op = await operation();
            await confirmGuard(op.prepared);
            const signedSend = await signSingleSendSend(op.prepared, verifier());
            const gate = deferred<void>();
            const entered = deferred<void>();
            const finalization = settle(finalizeSingleSendSend(op.prepared, signedSend, pausedVerifier(gate, entered)));
            await entered.promise;
            let abortJournal = 0;
            const abortResult = await settle(
                abortSingleSend(op.prepared, {
                    userConfirmed: true,
                    journal: async () => {
                        abortJournal += 1;
                    },
                }),
            );
            op.chain.confirmations.set(op.prepared.guardTxId, 0);
            gate.resolve();
            const finalizationResult = await finalization;

            expect(abortResult.status).to.equal('rejected');
            expect(String(abortResult.reason)).to.include('ASYNC_OPERATION_IN_FLIGHT');
            expect(finalizationResult.status).to.equal('rejected');
            expect(String(finalizationResult.reason)).to.include('GUARD_NOT_CONFIRMED');
            expect(abortJournal).to.equal(0);
            expect(op.prepared.sendPsbt.isFinalized).to.equal(false);
            expect(op.events.some((event) => event.event === 'SEND_FINALIZED')).to.equal(false);
            expect(op.chain.broadcasts).to.have.length(1);
            expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
            expect(getSequentialSingleSendState(op.prepared)).to.equal('ABORT');
        });

        it('does not broadcast send when broadcast fresh is pending across abort and reorg', async () => {
            const op = await operation();
            await confirmGuard(op.prepared);
            const signedSend = await signSingleSendSend(op.prepared, verifier());
            await finalizeSingleSendSend(op.prepared, signedSend, verifier());
            const gate = deferred<void>();
            const entered = deferred<void>();
            const broadcast = settle(broadcastSingleSendSend(op.prepared, pausedVerifier(gate, entered)));
            await entered.promise;
            let abortJournal = 0;
            const abortResult = await settle(
                abortSingleSend(op.prepared, {
                    userConfirmed: true,
                    journal: async () => {
                        abortJournal += 1;
                    },
                }),
            );
            op.chain.confirmations.set(op.prepared.guardTxId, 0);
            gate.resolve();
            const broadcastResult = await broadcast;

            expect(abortResult.status).to.equal('rejected');
            expect(String(abortResult.reason)).to.include('ASYNC_OPERATION_IN_FLIGHT');
            expect(broadcastResult.status).to.equal('rejected');
            expect(String(broadcastResult.reason)).to.include('GUARD_NOT_CONFIRMED');
            expect(abortJournal).to.equal(0);
            expect(op.chain.broadcasts).to.have.length(1);
            expect(op.utxoProvider.added).to.have.length(0);
            expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
            expect(getSequentialSingleSendState(op.prepared)).to.equal('ABORT');
        });

        it('rejects abort during confirmation and allows the same confirmation to finish', async () => {
            const op = await operation();
            const signedGuard = await signSingleSendGuard(op.prepared);
            await finalizeSingleSendGuard(op.prepared, signedGuard);
            await broadcastSingleSendGuard(op.prepared);
            const gate = deferred<number>();
            const entered = deferred<void>();
            op.chain.confirmationImpl = () => {
                entered.resolve();
                return gate.promise;
            };
            const confirmation = settle(waitForSingleSendGuardConfirmation(op.prepared));
            await entered.promise;
            let abortJournal = 0;
            const abortResult = await settle(
                abortSingleSend(op.prepared, {
                    userConfirmed: true,
                    journal: async () => {
                        abortJournal += 1;
                    },
                }),
            );
            gate.resolve(1);
            const confirmationResult = await confirmation;

            expect(abortResult.status).to.equal('rejected');
            expect(String(abortResult.reason)).to.include('ASYNC_OPERATION_IN_FLIGHT');
            expect(confirmationResult.status).to.equal('fulfilled');
            expect(abortJournal).to.equal(0);
            expect(getSequentialSingleSendState(op.prepared)).to.equal('GUARD_CONFIRMED');
            expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
            expect(op.chain.broadcasts).to.have.length(1);
        });

        it('rejects abort during completion journal and permits DONE after the journal resolves', async () => {
            const op = await operation();
            await confirmGuard(op.prepared);
            const signedSend = await signSingleSendSend(op.prepared, verifier());
            await finalizeSingleSendSend(op.prepared, signedSend, verifier());
            await broadcastSingleSendSend(op.prepared, verifier());
            const gate = deferred<void>();
            const entered = deferred<void>();
            let completionJournal = 0;
            const completion = settle(
                completeSingleSend(op.prepared, async () => {
                    completionJournal += 1;
                    entered.resolve();
                    await gate.promise;
                }),
            );
            await entered.promise;
            let abortJournal = 0;
            const abortResult = await settle(
                abortSingleSend(op.prepared, {
                    userConfirmed: true,
                    journal: async () => {
                        abortJournal += 1;
                    },
                }),
            );
            gate.resolve();
            const completionResult = await completion;

            expect(abortResult.status).to.equal('rejected');
            expect(String(abortResult.reason)).to.include('ASYNC_OPERATION_IN_FLIGHT');
            expect(completionResult.status).to.equal('fulfilled');
            expect(completionJournal).to.equal(1);
            expect(abortJournal).to.equal(0);
            expect(getSequentialSingleSendState(op.prepared)).to.equal('DONE');
            expect(op.utxoProvider.added).to.have.length(1);
            expect(op.leaseRegistry.get(op.operationId)).to.equal(undefined);
        });

        it('does not retain or finalize a send signature returned after reorg', async () => {
            const op = await operation();
            await confirmGuard(op.prepared);
            const [signedSend] = await testSigner.signPsbts([op.prepared.sendRequest]);
            const gate = deferred<string[]>();
            const entered = deferred<void>();
            op.signer.signImpl = () => {
                entered.resolve();
                return gate.promise;
            };
            const signing = settle(signSingleSendSend(op.prepared, verifier()));
            await entered.promise;
            let abortJournal = 0;
            const abortResult = await settle(
                abortSingleSend(op.prepared, {
                    userConfirmed: true,
                    journal: async () => {
                        abortJournal += 1;
                    },
                }),
            );
            op.chain.confirmations.set(op.prepared.guardTxId, 0);
            gate.resolve([signedSend]);
            const signingResult = await signing;

            expect(abortResult.status).to.equal('rejected');
            expect(String(abortResult.reason)).to.include('ASYNC_OPERATION_IN_FLIGHT');
            expect(signingResult.status).to.equal('rejected');
            expect(String(signingResult.reason)).to.include('GUARD_NOT_CONFIRMED');
            expect(abortJournal).to.equal(0);
            expect(op.prepared.sendPsbt.isFinalized).to.equal(false);
            await expect(finalizeSingleSendSend(op.prepared, signedSend, verifier())).to.be.rejectedWith(
                'INVALID_STATE',
            );
            expect(op.prepared.sendPsbt.isFinalized).to.equal(false);
            expect(op.chain.broadcasts).to.have.length(1);
            expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
            expect(getSequentialSingleSendState(op.prepared)).to.equal('ABORT');
        });

        it('serializes abort journaling against abort, finalize and broadcast', async () => {
            const op = await operation();
            const signedGuard = await signSingleSendGuard(op.prepared);
            const gate = deferred<void>();
            const entered = deferred<void>();
            let firstJournal = 0;
            let secondJournal = 0;
            const firstAbort = settle(
                abortSingleSend(op.prepared, {
                    userConfirmed: true,
                    journal: async () => {
                        firstJournal += 1;
                        entered.resolve();
                        await gate.promise;
                    },
                }),
            );
            await entered.promise;
            expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
            expect(getSequentialSingleSendState(op.prepared)).to.equal('PREPARED');
            const secondAbort = await settle(
                abortSingleSend(op.prepared, {
                    userConfirmed: true,
                    journal: async () => {
                        secondJournal += 1;
                    },
                }),
            );
            const broadcast = await settle(broadcastSingleSendGuard(op.prepared));
            expect(() => finalizeSingleSendGuard(op.prepared, signedGuard)).to.throw('ASYNC_OPERATION_IN_FLIGHT');
            expect(secondAbort.status).to.equal('rejected');
            expect(String(secondAbort.reason)).to.include('ASYNC_OPERATION_IN_FLIGHT');
            expect(broadcast.status).to.equal('rejected');
            expect(String(broadcast.reason)).to.include('ASYNC_OPERATION_IN_FLIGHT');
            expect(secondJournal).to.equal(0);
            expect(op.chain.broadcasts).to.have.length(0);
            expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);

            gate.resolve();
            const firstAbortResult = await firstAbort;
            expect(firstAbortResult.status).to.equal('fulfilled');
            expect(firstJournal).to.equal(1);
            expect(getSequentialSingleSendState(op.prepared)).to.equal('ABORT');
            expect(op.leaseRegistry.get(op.operationId)).to.equal(undefined);
        });
    });

    describe('terminal evidence, retired operations and UNKNOWN recovery', () => {
        function tamperFinalPsbt(psbt: ExtPsbt): void {
            psbt.data.addUnknownKeyValToInput(0, {
                key: new Uint8Array([250]),
                value: new Uint8Array([1]),
            });
        }

        async function retryPrepare(operationId: string, leaseRegistry: InMemoryPendingInputLeaseRegistry) {
            const signer = new RecordingSigner();
            const chain = new RecordingChain();
            const promise = prepareSingleSend(
                signer,
                new RecordingUtxoProvider([getDummyUtxo(address, 100000000)]),
                chain,
                generater.deployInfo.minterAddr,
                [await nextToken()],
                [{ address: receiver, amount: 3n }],
                change,
                2,
                { operationId, network: 'pearl-testnet', leaseRegistry },
            );
            return { promise, signer, chain };
        }

        async function unknownSendOperation() {
            const op = await operation();
            await confirmGuard(op.prepared);
            const signedSend = await signSingleSendSend(op.prepared, verifier());
            const send = await finalizeSingleSendSend(op.prepared, signedSend, verifier());
            op.chain.broadcastImpl = async () => '00'.repeat(32);
            await expect(broadcastSingleSendSend(op.prepared, verifier())).to.be.rejectedWith(
                'BROADCAST_TXID_MISMATCH',
            );
            op.chain.broadcastImpl = undefined;
            expect(getSequentialSingleSendState(op.prepared)).to.equal('SEND_BROADCAST_UNKNOWN');
            op.chain.confirmationCalls.length = 0;
            return { ...op, send };
        }

        it('binds broadcast and rejected-abort verification to private final evidence', async () => {
            const broadcastOp = await operation();
            const broadcastSigned = await signSingleSendGuard(broadcastOp.prepared);
            const broadcastGuard = finalizeSingleSendGuard(broadcastOp.prepared, broadcastSigned);
            tamperFinalPsbt(broadcastGuard.psbt);
            const broadcastResult = await settle(broadcastSingleSendGuard(broadcastOp.prepared));
            expect(broadcastResult.status).to.equal('rejected');
            expect(String(broadcastResult.reason)).to.include('FINAL_EVIDENCE_MISMATCH');
            expect(Object.isFrozen(broadcastGuard)).to.equal(true);
            expect(broadcastOp.chain.broadcasts).to.have.length(0);
            expect(broadcastOp.leaseRegistry.get(broadcastOp.operationId)).not.to.equal(undefined);

            const abortOp = await operation();
            const abortSigned = await signSingleSendGuard(abortOp.prepared);
            const abortGuard = finalizeSingleSendGuard(abortOp.prepared, abortSigned);
            abortOp.chain.broadcastImpl = async () => {
                throw new Error('node rejected');
            };
            await expect(
                broadcastSingleSendGuard(abortOp.prepared, { onError: () => 'node-rejected' }),
            ).to.be.rejectedWith('BROADCAST_NODE_REJECTED');
            tamperFinalPsbt(abortGuard.psbt);
            let verifyCount = 0;
            let journalCount = 0;
            const abortResult = await settle(
                abortSingleSend(abortOp.prepared, {
                    userConfirmed: true,
                    verifyNotAccepted: async () => {
                        verifyCount += 1;
                        return true;
                    },
                    journal: async () => {
                        journalCount += 1;
                    },
                }),
            );
            expect(abortResult.status).to.equal('rejected');
            expect(String(abortResult.reason)).to.include('FINAL_EVIDENCE_MISMATCH');
            expect(verifyCount).to.equal(0);
            expect(journalCount).to.equal(0);
            expect(abortOp.leaseRegistry.get(abortOp.operationId)).not.to.equal(undefined);
            expect(getSequentialSingleSendState(abortOp.prepared)).to.equal('GUARD_FINALIZED');
        });

        it('rejects mutated final send PSBT before DONE journal or local balance', async () => {
            const op = await operation();
            await confirmGuard(op.prepared);
            const signedSend = await signSingleSendSend(op.prepared, verifier());
            const send = await finalizeSingleSendSend(op.prepared, signedSend, verifier());
            await broadcastSingleSendSend(op.prepared, verifier());
            tamperFinalPsbt(send.psbt);
            let journalCount = 0;
            const completion = await settle(
                completeSingleSend(op.prepared, async () => {
                    journalCount += 1;
                }),
            );
            expect(completion.status).to.equal('rejected');
            expect(String(completion.reason)).to.include('FINAL_EVIDENCE_MISMATCH');
            expect(Object.isFrozen(send)).to.equal(true);
            expect(journalCount).to.equal(0);
            expect(op.utxoProvider.added).to.have.length(0);
            expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
            expect(getSequentialSingleSendState(op.prepared)).to.equal('SEND_BROADCAST');
        });

        it('journals the exact authorized signedGuardHex for signed-only abort', async () => {
            const op = await operation();
            const signedGuard = await signSingleSendGuard(op.prepared);
            let evidence: { raw?: string; signedGuardHex?: string } | undefined;
            await abortSingleSend(op.prepared, {
                userConfirmed: true,
                journal: async (journalEvidence) => {
                    evidence = journalEvidence;
                },
            });
            expect(evidence?.signedGuardHex).to.equal(signedGuard);
            expect(evidence?.raw).to.equal(undefined);
            expect(op.prepared.guardPsbt.isFinalized).to.equal(false);
            expect(op.chain.broadcasts).to.have.length(0);
            expect(getSequentialSingleSendState(op.prepared)).to.equal('ABORT');
            expect(op.leaseRegistry.get(op.operationId)).to.equal(undefined);
        });

        it('retires operationId after abort release and enforces tombstones after restore', async () => {
            const op = await operation();
            await abortSingleSend(op.prepared, { userConfirmed: true });
            const retry = await retryPrepare(op.operationId, op.leaseRegistry);
            await expect(retry.promise).to.be.rejectedWith('OPERATION_ID_RETIRED');
            expect(retry.signer.calls).to.have.length(0);
            expect(retry.chain.broadcasts).to.have.length(0);

            const retired = op.leaseRegistry.retiredSnapshot();
            expect(retired).to.have.length(1);
            expect(retired[0].constructionDigest).to.equal(op.prepared.constructionDigest);
            expect(retired[0].network).to.equal(op.prepared.network);
            const restored = new InMemoryPendingInputLeaseRegistry();
            restored.restore([], retired);
            restored.markReconciled();
            const restoredRetry = await retryPrepare(op.operationId, restored);
            await expect(restoredRetry.promise).to.be.rejectedWith('OPERATION_ID_RETIRED');
            expect(restoredRetry.signer.calls).to.have.length(0);
            expect(restoredRetry.chain.broadcasts).to.have.length(0);
        });

        it('retires operationId after DONE release', async () => {
            const op = await operation();
            await confirmGuard(op.prepared);
            const signedSend = await signSingleSendSend(op.prepared, verifier());
            await finalizeSingleSendSend(op.prepared, signedSend, verifier());
            await broadcastSingleSendSend(op.prepared, verifier());
            await completeSingleSend(op.prepared, async () => undefined);
            expect(op.leaseRegistry.get(op.operationId)).to.equal(undefined);
            const retry = await retryPrepare(op.operationId, op.leaseRegistry);
            await expect(retry.promise).to.be.rejectedWith('OPERATION_ID_RETIRED');
            expect(retry.signer.calls).to.have.length(0);
            expect(retry.chain.broadcasts).to.have.length(0);
            expect(op.leaseRegistry.retiredSnapshot()[0].constructionDigest).to.equal(op.prepared.constructionDigest);
        });

        it('recovers accepted SEND_BROADCAST_UNKNOWN only from the pinned prepared send txid', async () => {
            const op = await unknownSendOperation();
            op.chain.confirmations.set(op.send.txid, 1);
            const recovered = await pts.waitForSingleSendSendConfirmation(op.prepared, { timeoutMs: 1 });
            expect(recovered.confirmations).to.equal(1);
            expect(recovered.raw).to.equal(op.send.raw);
            expect(recovered.broadcastRaw).to.equal(op.send.raw);
            expect(recovered.txid).to.equal(op.prepared.sendTxId);
            expect(op.chain.confirmationCalls).to.deep.equal([op.prepared.sendTxId]);
            expect(getSequentialSingleSendState(op.prepared)).to.equal('SEND_BROADCAST');
            let journalCount = 0;
            await completeSingleSend(op.prepared, async () => {
                journalCount += 1;
            });
            expect(journalCount).to.equal(1);
            expect(op.utxoProvider.added).to.have.length(1);
            expect(op.leaseRegistry.get(op.operationId)).to.equal(undefined);
        });

        it('keeps explicitly rejected SEND_BROADCAST_UNKNOWN without release or completion', async () => {
            const op = await unknownSendOperation();
            op.chain.confirmationImpl = async () => {
                throw new Error('pinned rejection');
            };
            const recovery = await settle(
                pts.waitForSingleSendSendConfirmation(op.prepared, { onError: () => 'rejected' }),
            );
            expect(recovery.status).to.equal('rejected');
            expect(String(recovery.reason)).to.include('SEND_BROADCAST_REJECTED');
            expect(getSequentialSingleSendState(op.prepared)).to.equal('SEND_BROADCAST_UNKNOWN');
            await expect(abortSingleSend(op.prepared, { userConfirmed: true })).to.be.rejectedWith(
                'RELEASE_NOT_ALLOWED',
            );
            expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
            expect(op.utxoProvider.added).to.have.length(0);
            expect(op.chain.broadcasts).to.have.length(2);
        });

        it('keeps timed-out SEND_BROADCAST_UNKNOWN and forbids blind rebroadcast or resigning', async () => {
            const op = await unknownSendOperation();
            op.chain.confirmations.set(op.send.txid, 0);
            const recovered = await pts.waitForSingleSendSendConfirmation(op.prepared, {
                timeoutMs: 5,
                pollIntervalMs: 1,
            });
            expect(recovered.confirmations).to.equal(0);
            expect(recovered.raw).to.equal(op.send.raw);
            expect(recovered.txid).to.equal(op.prepared.sendTxId);
            expect(getSequentialSingleSendState(op.prepared)).to.equal('SEND_BROADCAST_UNKNOWN');
            await expect(broadcastSingleSendSend(op.prepared, verifier())).to.be.rejectedWith('INVALID_STATE');
            await expect(signSingleSendSend(op.prepared, verifier())).to.be.rejectedWith('INVALID_STATE');
            await expect(abortSingleSend(op.prepared, { userConfirmed: true })).to.be.rejectedWith(
                'RELEASE_NOT_ALLOWED',
            );
            expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
            expect(op.signer.calls).to.have.length(2);
            expect(op.chain.broadcasts).to.have.length(2);
            expect(op.utxoProvider.added).to.have.length(0);
        });

        describe('accepted continuations and frozen prepare options', () => {
            it('moves guard post-resolve evidence failure to UNKNOWN and never releases after PSBT restore', async () => {
                const op = await operation();
                const signedGuard = await signSingleSendGuard(op.prepared);
                const guard = finalizeSingleSendGuard(op.prepared, signedGuard);
                const originalPsbtHex = guard.psbt.toHex();
                const input = guard.psbt.data.inputs[0];
                const originalUnknownKeyVals = input.unknownKeyVals;
                const gate = deferred<string>();
                const entered = deferred<void>();
                op.chain.broadcastImpl = () => {
                    entered.resolve();
                    return gate.promise;
                };
                const broadcast = settle(broadcastSingleSendGuard(op.prepared));
                await entered.promise;
                tamperFinalPsbt(guard.psbt);
                gate.resolve(guard.txid);
                const broadcastResult = await broadcast;

                expect(broadcastResult.status).to.equal('rejected');
                expect(String(broadcastResult.reason)).to.include('FINAL_EVIDENCE_MISMATCH');
                expect(getSequentialSingleSendState(op.prepared)).to.equal('GUARD_BROADCAST_UNKNOWN');
                expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
                if (originalUnknownKeyVals === undefined) {
                    delete input.unknownKeyVals;
                } else {
                    input.unknownKeyVals = originalUnknownKeyVals;
                }
                expect(guard.psbt.toHex()).to.equal(originalPsbtHex);
                await expect(abortSingleSend(op.prepared, { userConfirmed: true })).to.be.rejectedWith(
                    'RELEASE_NOT_ALLOWED',
                );
                expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
                await waitForSingleSendGuardConfirmation(op.prepared);
                expect(getSequentialSingleSendState(op.prepared)).to.equal('GUARD_CONFIRMED');
                expect(op.chain.broadcasts).to.deep.equal([guard.raw]);
            });

            it('moves send post-resolve evidence failure to UNKNOWN and recovers the original send txid', async () => {
                const op = await operation();
                const guard = await confirmGuard(op.prepared);
                const signedSend = await signSingleSendSend(op.prepared, verifier());
                const send = await finalizeSingleSendSend(op.prepared, signedSend, verifier());
                const originalPsbtHex = send.psbt.toHex();
                const input = send.psbt.data.inputs[0];
                const originalUnknownKeyVals = input.unknownKeyVals ? [...input.unknownKeyVals] : input.unknownKeyVals;
                const gate = deferred<string>();
                const entered = deferred<void>();
                op.chain.broadcastImpl = () => {
                    entered.resolve();
                    return gate.promise;
                };
                const broadcast = settle(broadcastSingleSendSend(op.prepared, verifier()));
                await entered.promise;
                tamperFinalPsbt(send.psbt);
                gate.resolve(send.txid);
                const broadcastResult = await broadcast;

                expect(broadcastResult.status).to.equal('rejected');
                expect(String(broadcastResult.reason)).to.include('FINAL_EVIDENCE_MISMATCH');
                expect(getSequentialSingleSendState(op.prepared)).to.equal('SEND_BROADCAST_UNKNOWN');
                expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
                expect(op.utxoProvider.added).to.have.length(0);
                if (originalUnknownKeyVals === undefined) {
                    delete input.unknownKeyVals;
                } else {
                    input.unknownKeyVals = originalUnknownKeyVals;
                }
                expect(send.psbt.toHex()).to.equal(originalPsbtHex);
                await expect(abortSingleSend(op.prepared, { userConfirmed: true })).to.be.rejectedWith(
                    'RELEASE_NOT_ALLOWED',
                );
                expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);

                const recovered = await pts.waitForSingleSendSendConfirmation(op.prepared);
                expect(recovered.raw).to.equal(send.raw);
                expect(recovered.broadcastRaw).to.equal(send.raw);
                expect(recovered.txid).to.equal(send.txid);
                expect(recovered.confirmations).to.be.at.least(1);
                expect(getSequentialSingleSendState(op.prepared)).to.equal('SEND_BROADCAST');
                let journalCount = 0;
                await completeSingleSend(op.prepared, async () => {
                    journalCount += 1;
                });
                expect(journalCount).to.equal(1);
                expect(op.utxoProvider.added).to.have.length(1);
                expect(op.leaseRegistry.get(op.operationId)).to.equal(undefined);
                expect(op.signer.calls).to.have.length(2);
                expect(op.chain.broadcasts).to.deep.equal([guard.raw, send.raw]);
            });

            it('moves guard post-reject evidence failure to UNKNOWN and never releases after PSBT restore', async () => {
                const op = await operation();
                const signedGuard = await signSingleSendGuard(op.prepared);
                const guard = finalizeSingleSendGuard(op.prepared, signedGuard);
                const originalPsbtHex = guard.psbt.toHex();
                const input = guard.psbt.data.inputs[0];
                const originalUnknownKeyVals = input.unknownKeyVals ? [...input.unknownKeyVals] : input.unknownKeyVals;
                const gate = deferred<string>();
                const entered = deferred<void>();
                op.chain.broadcastImpl = () => {
                    entered.resolve();
                    return gate.promise;
                };
                const broadcast = settle(broadcastSingleSendGuard(op.prepared));
                await entered.promise;
                tamperFinalPsbt(guard.psbt);
                gate.reject(new Error('accepted but response lost'));
                const broadcastResult = await broadcast;

                expect(broadcastResult.status).to.equal('rejected');
                expect(String(broadcastResult.reason)).to.include('FINAL_EVIDENCE_MISMATCH');
                expect(getSequentialSingleSendState(op.prepared)).to.equal('GUARD_BROADCAST_UNKNOWN');
                expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
                if (originalUnknownKeyVals === undefined) {
                    delete input.unknownKeyVals;
                } else {
                    input.unknownKeyVals = originalUnknownKeyVals;
                }
                expect(guard.psbt.toHex()).to.equal(originalPsbtHex);
                await expect(abortSingleSend(op.prepared, { userConfirmed: true })).to.be.rejectedWith(
                    'RELEASE_NOT_ALLOWED',
                );
                expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
                await waitForSingleSendGuardConfirmation(op.prepared);
                expect(getSequentialSingleSendState(op.prepared)).to.equal('GUARD_CONFIRMED');
                expect(op.chain.broadcasts).to.deep.equal([guard.raw]);
            });

            it('moves send post-reject evidence failure to UNKNOWN and recovers the original send txid', async () => {
                const op = await operation();
                const guard = await confirmGuard(op.prepared);
                const signedSend = await signSingleSendSend(op.prepared, verifier());
                const send = await finalizeSingleSendSend(op.prepared, signedSend, verifier());
                const originalPsbtHex = send.psbt.toHex();
                const input = send.psbt.data.inputs[0];
                const originalUnknownKeyVals = input.unknownKeyVals ? [...input.unknownKeyVals] : input.unknownKeyVals;
                const gate = deferred<string>();
                const entered = deferred<void>();
                op.chain.broadcastImpl = () => {
                    entered.resolve();
                    return gate.promise;
                };
                const broadcast = settle(broadcastSingleSendSend(op.prepared, verifier()));
                await entered.promise;
                tamperFinalPsbt(send.psbt);
                gate.reject(new Error('accepted but response lost'));
                const broadcastResult = await broadcast;

                expect(broadcastResult.status).to.equal('rejected');
                expect(String(broadcastResult.reason)).to.include('FINAL_EVIDENCE_MISMATCH');
                expect(getSequentialSingleSendState(op.prepared)).to.equal('SEND_BROADCAST_UNKNOWN');
                expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
                expect(op.utxoProvider.added).to.have.length(0);
                if (originalUnknownKeyVals === undefined) {
                    delete input.unknownKeyVals;
                } else {
                    input.unknownKeyVals = originalUnknownKeyVals;
                }
                expect(send.psbt.toHex()).to.equal(originalPsbtHex);
                await expect(abortSingleSend(op.prepared, { userConfirmed: true })).to.be.rejectedWith(
                    'RELEASE_NOT_ALLOWED',
                );
                expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);

                const recovered = await pts.waitForSingleSendSendConfirmation(op.prepared);
                expect(recovered.raw).to.equal(send.raw);
                expect(recovered.broadcastRaw).to.equal(send.raw);
                expect(recovered.txid).to.equal(send.txid);
                expect(recovered.confirmations).to.be.at.least(1);
                expect(getSequentialSingleSendState(op.prepared)).to.equal('SEND_BROADCAST');
                let journalCount = 0;
                await completeSingleSend(op.prepared, async () => {
                    journalCount += 1;
                });
                expect(journalCount).to.equal(1);
                expect(op.utxoProvider.added).to.have.length(1);
                expect(op.leaseRegistry.get(op.operationId)).to.equal(undefined);
                expect(op.signer.calls).to.have.length(2);
                expect(op.chain.broadcasts).to.deep.equal([guard.raw, send.raw]);
            });

            it('keeps the prepare-time network across deferred construction', async () => {
                const input = await nextToken();
                const signer = new RecordingSigner();
                const chain = new RecordingChain();
                const leaseRegistry = new InMemoryPendingInputLeaseRegistry();
                leaseRegistry.markReconciled();
                const publicKey = deferred<string>();
                signer.getPublicKey = () => publicKey.promise;
                const prepareOptions = {
                    operationId: 'frozen-network',
                    network: 'pearl-testnet' as 'pearl-testnet' | 'pearl-mainnet',
                    leaseRegistry,
                };
                const pending = prepareSingleSend(
                    signer,
                    new RecordingUtxoProvider([getDummyUtxo(address, 100000000)]),
                    chain,
                    generater.deployInfo.minterAddr,
                    [input],
                    [{ address: receiver, amount: 2n }],
                    change,
                    1,
                    prepareOptions,
                );
                prepareOptions.network = 'pearl-mainnet';
                publicKey.resolve(await testSigner.getPublicKey());
                const prepared = await pending;

                expect(prepared.network).to.equal('pearl-testnet');
                expect(prepared.constructionSummary.network).to.equal('pearl-testnet');
                expect(prepared.lease.network).to.equal('pearl-testnet');
                expect(leaseRegistry.get('frozen-network')?.network).to.equal('pearl-testnet');
                expect(leaseRegistry.get('frozen-network')?.constructionDigest).to.equal(prepared.constructionDigest);
                expect(signer.calls).to.have.length(0);
                expect(chain.broadcasts).to.have.length(0);
            });

            it('keeps the prepare-time registry and event callback across deferred construction', async () => {
                const input = await nextToken();
                const signer = new RecordingSigner();
                const chain = new RecordingChain();
                const leaseRegistry = new InMemoryPendingInputLeaseRegistry();
                const replacementRegistry = new InMemoryPendingInputLeaseRegistry();
                leaseRegistry.markReconciled();
                replacementRegistry.markReconciled();
                const originalEvents: SingleSendEvent[] = [];
                const replacementEvents: SingleSendEvent[] = [];
                const publicKey = deferred<string>();
                signer.getPublicKey = () => publicKey.promise;
                const prepareOptions = {
                    operationId: 'frozen-registry',
                    network: 'pearl-testnet' as const,
                    leaseRegistry,
                    onEvent: (event: SingleSendEvent) => originalEvents.push(event),
                };
                const pending = prepareSingleSend(
                    signer,
                    new RecordingUtxoProvider([getDummyUtxo(address, 100000000)]),
                    chain,
                    generater.deployInfo.minterAddr,
                    [input],
                    [{ address: receiver, amount: 2n }],
                    change,
                    1,
                    prepareOptions,
                );
                prepareOptions.leaseRegistry = replacementRegistry;
                prepareOptions.onEvent = (event: SingleSendEvent) => replacementEvents.push(event);
                publicKey.resolve(await testSigner.getPublicKey());
                const prepared = await pending;

                expect(leaseRegistry.get('frozen-registry')?.prepared).to.equal(prepared);
                expect(replacementRegistry.get('frozen-registry')).to.equal(undefined);
                expect(originalEvents.some((event) => event.event === 'PREPARED')).to.equal(true);
                expect(replacementEvents).to.have.length(0);
                expect(signer.calls).to.have.length(0);
                expect(chain.broadcasts).to.have.length(0);
            });

            it('recovers send accepted after guard confirmation query failure', async () => {
                const op = await operation();
                await confirmGuard(op.prepared);
                const signedSend = await signSingleSendSend(op.prepared, verifier());
                const send = await finalizeSingleSendSend(op.prepared, signedSend, verifier());
                let failGuard = false;
                op.chain.confirmationImpl = async (txid) => {
                    if (failGuard && txid === op.prepared.guardTxId) {
                        throw new Error('guard query failed after send acceptance');
                    }
                    return 1;
                };
                const gate = deferred<string>();
                const entered = deferred<void>();
                op.chain.broadcastImpl = () => {
                    failGuard = true;
                    entered.resolve();
                    return gate.promise;
                };
                const broadcast = settle(broadcastSingleSendSend(op.prepared, verifier()));
                await entered.promise;
                gate.resolve(send.txid);
                const broadcastResult = await broadcast;

                expect(broadcastResult.status).to.equal('rejected');
                expect(String(broadcastResult.reason)).to.include('CONFIRMATION_QUERY_FAILED');
                expect(getSequentialSingleSendState(op.prepared)).to.equal('SEND_BROADCAST_UNKNOWN');
                expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
                expect(op.utxoProvider.added).to.have.length(0);
                await expect(abortSingleSend(op.prepared, { userConfirmed: true })).to.be.rejectedWith(
                    'RELEASE_NOT_ALLOWED',
                );
                const recovered = await pts.waitForSingleSendSendConfirmation(op.prepared);
                expect(recovered.txid).to.equal(send.txid);
                expect(getSequentialSingleSendState(op.prepared)).to.equal('SEND_BROADCAST');
                failGuard = false;
                let journalCount = 0;
                await completeSingleSend(op.prepared, async () => {
                    journalCount += 1;
                });
                expect(journalCount).to.equal(1);
                expect(op.utxoProvider.added).to.have.length(1);
                expect(op.leaseRegistry.get(op.operationId)).to.equal(undefined);
            });

            it('recovers post-journal reorg as UNKNOWN without duplicate journal or balance', async () => {
                const op = await operation();
                await confirmGuard(op.prepared);
                const signedSend = await signSingleSendSend(op.prepared, verifier());
                await finalizeSingleSendSend(op.prepared, signedSend, verifier());
                await broadcastSingleSendSend(op.prepared, verifier());
                let zeroGuard = false;
                op.chain.confirmationImpl = async (txid) => (zeroGuard && txid === op.prepared.guardTxId ? 0 : 1);
                const gate = deferred<void>();
                const entered = deferred<void>();
                let journalCount = 0;
                const journal = async () => {
                    journalCount += 1;
                    zeroGuard = true;
                    entered.resolve();
                    await gate.promise;
                };
                const completion = settle(completeSingleSend(op.prepared, journal));
                await entered.promise;
                gate.resolve();
                const completionResult = await completion;

                expect(completionResult.status).to.equal('rejected');
                expect(String(completionResult.reason)).to.include('GUARD_NOT_CONFIRMED');
                expect(getSequentialSingleSendState(op.prepared)).to.equal('SEND_BROADCAST_UNKNOWN');
                expect(journalCount).to.equal(1);
                expect(op.utxoProvider.added).to.have.length(0);
                expect(op.leaseRegistry.get(op.operationId)).not.to.equal(undefined);
                await expect(abortSingleSend(op.prepared, { userConfirmed: true })).to.be.rejectedWith(
                    'RELEASE_NOT_ALLOWED',
                );
                zeroGuard = false;
                await pts.waitForSingleSendSendConfirmation(op.prepared);
                expect(getSequentialSingleSendState(op.prepared)).to.equal('SEND_BROADCAST');
                await completeSingleSend(op.prepared, journal);
                expect(journalCount).to.equal(1);
                expect(op.utxoProvider.added).to.have.length(1);
                expect(op.leaseRegistry.get(op.operationId)).to.equal(undefined);
            });
        });
    });
});
