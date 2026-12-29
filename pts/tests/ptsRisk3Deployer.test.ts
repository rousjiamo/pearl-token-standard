import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import { Psbt } from '@scrypt-inc/bitcoinjs-lib';
import {
    bvmVerify,
    DefaultSigner,
    ExtPsbt,
    fill,
    FixedArray,
    getBackTraceInfo,
    Int32,
    PubKey,
    Ripemd160,
    STATE_OUTPUT_COUNT_MAX,
    toByteString,
    TX_INPUT_COUNT_MAX,
    ByteString,
    sha256,
} from '@scrypt-inc/scrypt-ts-btc';
import {
    catToXOnly,
    CAT20,
    CAT20Covenant,
    CAT20Guard1TokenType,
    CAT20Guard2TokenTypes,
    CAT20GuardCovenant,
    CAT20State,
    CAT20Utxo,
    OpenMinterCat20Meta,
    Postage,
    toTokenAddress,
    unlockCAT20Guard,
} from '@pearl/cat-sdk';
import { testSigner } from './utils/testSigner';
import { TestFTGenerater } from './utils/testFTGenerater';
import { testChainProvider, testUtxoProvider } from './utils/testProvider';
import { loadAllArtifacts } from './features/cat20/utils';

// guard2 deployer authorization; the guard has no spend path without its token inputs.
// Every case builds the guard tx and the spending tx directly and runs the interpreter
// on every input; a construction error (the contract's own off-chain run) counts as reject.

const stranger = new DefaultSigner();

describe('guard2: deployer authorization', () => {
    let gen: TestFTGenerater;
    let address: string;
    let pubkey: string;
    let owner: Ripemd160;

    before(async () => {
        loadAllArtifacts();
        address = await testSigner.getAddress();
        pubkey = await testSigner.getPublicKey();
        owner = Ripemd160(toTokenAddress(address));
        const metadata: OpenMinterCat20Meta = {
            name: 'g',
            symbol: 'G',
            decimals: 0,
            max: 21000000n,
            limit: 1000n,
            premine: 3150000n,
            preminerAddr: owner,
            minterMd5: '',
        };
        gen = await TestFTGenerater.init(metadata);
    });

    async function tokens(n: number): Promise<CAT20Utxo[]> {
        const r: CAT20Utxo[] = [];
        for (let i = 0; i < n; i++) r.push(await gen.mintTokenToHash160(owner, 100n + BigInt(i)));
        return r;
    }

    /** guard2 that burns all of `utxos` (as pts burn() builds it), deployer = `deployer`. */
    async function guardTx(
        utxos: CAT20Utxo[],
        deployer = toTokenAddress(address),
        mutateGuard?: (guard: CAT20GuardCovenant) => void,
    ) {
        const traced = await CAT20Covenant.backtrace(
            utxos.map((u) => ({ ...u, minterAddr: gen.deployInfo.minterAddr })),
            testChainProvider,
        );
        const { guard } = CAT20Covenant.createBurnGuard(
            traced.map((t, i) => ({ token: t.token, inputIndex: i })),
            deployer,
        );
        expect(guard.selectedAlias).to.equal('guard2TokenTypes');
        mutateGuard?.(guard);
        const fee = (await testUtxoProvider.getUtxos(address)).sort((a, b) => b.satoshis - a.satoshis)[0];
        const psbt = new ExtPsbt()
            .spendUTXO([fee])
            .addCovenantOutput(guard, Postage.GUARD_POSTAGE)
            .change(address, 1)
            .seal();
        guard.bindToUtxo(psbt.getStatefulCovenantUtxo(1));
        const signed = await testSigner.signPsbt(psbt.toHex(), psbt.psbtOptions());
        psbt.combine(Psbt.fromHex(signed)).finalizeAllInputs();
        await testChainProvider.broadcast(psbt.extractTransaction().toHex());
        return { guard, traced, feeOut: psbt.getUtxo(2) };
    }

    type Opts = {
        signer?: DefaultSigner;
        // present the deployer's own public key but a signature from `signer`
        claimDeployerKey?: boolean;
        withTokens?: boolean;
        // contract-form deployer: point contractInputIndexVal at this input (fee input = guard index + 1)
        contractInputOffset?: number;
        contractInputIndex?: bigint;
        // add an output locked to the guard's token script (546 grains)
        tokenOutput?: boolean;
        // add a real token output (valid CAT20 state, 100 units to the owner) and declare it
        mintOutput?: boolean;
    };

    /** Spend the guard with its token inputs (or, to prove it fails, without them). */
    async function spend(g: Awaited<ReturnType<typeof guardTx>>, o: Opts = {}): Promise<true | string> {
        const signer = o.signer ?? testSigner;
        const sAddr = await signer.getAddress();
        const sPub = await signer.getPublicKey();
        const withTokens = o.withTokens ?? true;
        try {
            const psbt = new ExtPsbt();
            const inputs = withTokens ? g.traced : [];
            for (const t of inputs) psbt.addCovenantInput(t.token);
            const guardIndex = inputs.length;
            psbt.addCovenantInput(g.guard, 'guard2TokenTypes').spendUTXO([g.feeOut]);
            if (o.mintOutput) {
                // a covenant output: the psbt writes the state hash root at output 0 itself
                psbt.addCovenantOutput(
                    new CAT20Covenant(gen.deployInfo.minterAddr, { ownerAddr: owner, amount: 100n }),
                    546,
                );
            } else {
                psbt.addOutput({ script: psbt.stateHashRootScript, value: 0n });
            }
            if (o.tokenOutput) {
                psbt.addOutput({ script: Buffer.from(g.guard.state!.tokenScripts[0], 'hex'), value: 546n });
            }
            psbt.change(address, 1);
            inputs.forEach((t, i) => {
                psbt.updateCovenantInput(i, t.token, {
                    invokeMethod: (contract: CAT20, cur: ExtPsbt) => {
                        contract.unlock(
                            {
                                userPubKeyPrefix: '',
                                userXOnlyPubKey: PubKey(catToXOnly(pubkey, true)),
                                userSig: cur.getSig(i, { address }),
                                contractInputIndexVal: -1n,
                            },
                            g.guard.state!,
                            BigInt(guardIndex),
                            getBackTraceInfo(t.trace.prevTxHex, t.trace.prevPrevTxHex, t.trace.prevTxInput),
                        );
                    },
                });
            });
            const states = fill<CAT20State, typeof TX_INPUT_COUNT_MAX>(
                { ownerAddr: toByteString(''), amount: 0n },
                TX_INPUT_COUNT_MAX,
            );
            inputs.forEach((t, i) => (states[i] = t.token.state!));
            psbt.updateCovenantInput(guardIndex, g.guard, {
                contractAlias: 'guard2TokenTypes',
                invokeMethod: (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, cur: ExtPsbt) => {
                    const n = cur.txOutputs.length - 1;
                    const owners = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
                    const sats = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
                    const amounts = fill(0n, STATE_OUTPUT_COUNT_MAX);
                    const indexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
                    const list = cur.getOutputSatoshisList();
                    for (let i = 0; i < n; i++) {
                        const script = Buffer.from(cur.txOutputs[i + 1].script).toString('hex');
                        owners[i] = script;
                        sats[i] = list[i + 1];
                        if (o.mintOutput && script === g.guard.state!.tokenScripts[0]) {
                            owners[i] = owner;
                            amounts[i] = 100n;
                            indexes[i] = 0n;
                        }
                    }
                    unlockCAT20Guard(
                        contract,
                        owners as FixedArray<ByteString, typeof STATE_OUTPUT_COUNT_MAX>,
                        amounts as FixedArray<Int32, typeof STATE_OUTPUT_COUNT_MAX>,
                        indexes as FixedArray<Int32, typeof STATE_OUTPUT_COUNT_MAX>,
                        sats as FixedArray<ByteString, typeof STATE_OUTPUT_COUNT_MAX>,
                        states,
                        BigInt(n),
                        o.contractInputIndex !== undefined || o.contractInputOffset !== undefined
                            ? {
                                  userPubKeyPrefix: '',
                                  userXOnlyPubKey: toByteString('') as PubKey,
                                  userSig: toByteString('') as never,
                                  contractInputIndexVal:
                                      o.contractInputIndex ?? BigInt(guardIndex + o.contractInputOffset!),
                              }
                            : {
                                  userPubKeyPrefix: '',
                                  userXOnlyPubKey: PubKey(catToXOnly(o.claimDeployerKey ? pubkey : sPub, true)),
                                  userSig: cur.getSig(guardIndex, { address: sAddr }),
                                  contractInputIndexVal: -1n,
                              },
                    );
                },
            });
            psbt.seal();
            const signed = await signer.signPsbt(psbt.toHex(), psbt.psbtOptions());
            psbt.combine(Psbt.fromHex(signed));
            if (signer !== testSigner) {
                const own = await testSigner.signPsbt(psbt.toHex(), psbt.psbtOptions());
                psbt.combine(Psbt.fromHex(own));
            }
            psbt.finalizeAllInputs();
            for (let i = 0; i < psbt.txInputs.length; i++) {
                const r = bvmVerify(psbt, i);
                if (r !== true) return `input ${i}: ${r}`;
            }
            return true;
        } catch (e) {
            if (process.env.SHOW_REJECT) console.log((e as Error).stack);
            return `build: ${(e as Error).message}`;
        }
    }

    it('burn with the deployer signature passes', async () => {
        const g = await guardTx(await tokens(2));
        expect(await spend(g)).to.equal(true);
    });

    it('burn signed by someone else is rejected', async () => {
        const g = await guardTx(await tokens(1));
        expect(await spend(g, { signer: stranger })).to.not.equal(true);
    });

    it('burn with the deployer key but a wrong signature is rejected', async () => {
        const g = await guardTx(await tokens(1));
        expect(await spend(g, { signer: stranger, claimDeployerKey: true })).to.not.equal(true);
    });

    it('a guard whose deployer is someone else cannot be used by the token owner', async () => {
        const g = await guardTx(await tokens(1), toTokenAddress(await stranger.getAddress()));
        expect(await spend(g)).to.not.equal(true);
    });

    it('the deployer cannot spend the guard without its token inputs', async () => {
        const g = await guardTx(await tokens(1));
        expect(await spend(g, { withTokens: false })).to.not.equal(true);
    });

    it('the deployer cannot spend the guard alone to an output at the token script', async () => {
        const g = await guardTx(await tokens(1));
        expect(await spend(g, { withTokens: false, tokenOutput: true })).to.not.equal(true);
    });

    it('the deployer cannot mint a token output from the guard alone', async () => {
        const g = await guardTx(await tokens(1));
        expect(await spend(g, { withTokens: false, mintOutput: true })).to.not.equal(true);
    });

    it('a burn that also writes an output at the token script is rejected', async () => {
        const g = await guardTx(await tokens(1));
        expect(await spend(g, { tokenOutput: true })).to.not.equal(true);
    });

    it('contract-form deployer: passes when the deployer contract is an input', async () => {
        const g = await guardTx(await tokens(1), sha256(toTokenAddress(address)));
        expect(await spend(g, { contractInputOffset: 1 })).to.equal(true);
    });

    it('contract-form deployer: rejected when the index points at another input', async () => {
        const g = await guardTx(await tokens(1), sha256(toTokenAddress(address)));
        expect(await spend(g, { contractInputIndex: 0n })).to.not.equal(true);
    });

    it('contract-form deployer: rejected when the index is out of range', async () => {
        const g = await guardTx(await tokens(1), sha256(toTokenAddress(address)));
        expect(await spend(g, { contractInputIndex: 9n })).to.not.equal(true);
    });

    it('contract-form deployer: rejected when no input carries the deployer script', async () => {
        const g = await guardTx(await tokens(1), sha256(toTokenAddress(await stranger.getAddress())));
        expect(await spend(g, { contractInputOffset: 1 })).to.not.equal(true);
    });

    it('risk 3: a self-referential deployer lets the guard authorize its own spend', async () => {
        const g = await guardTx(await tokens(1), undefined, (guard) => {
            guard.state!.deployerAddr = sha256(guard.lockingScriptHex);
        });
        expect(await spend(g, { contractInputOffset: 0 })).to.equal(true);
    });
});
