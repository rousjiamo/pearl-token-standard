import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import {
    CAT20,
    CAT20Covenant,
    CAT20Guard1TokenType,
    CAT20Guard2TokenTypes,
    CAT20GuardCovenant,
    Postage,
    TracedCAT20Token,
    catToXOnly,
    getDummyUtxo,
    isP2TR,
    pubKeyPrefix,
    toTokenAddress,
    unlockCAT20Guard,
} from '@pearl/cat-sdk';
import {
    ExtPsbt,
    PubKey,
    Sig,
    STATE_OUTPUT_COUNT_MAX,
    TX_INPUT_COUNT_MAX,
    Witness,
    bvmVerify,
    fill,
    getBackTraceInfo,
    hash160,
    sha256,
    toByteString,
    uint8ArrayToHex,
} from '@scrypt-inc/scrypt-ts-btc';
import { psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import { loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { testChainProvider } from './utils/testProvider';
import { createFt, TestFt } from './utils/testFTGenerater';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';

const { witnessStackToScriptWitness } = psbtutils;

describe('CAT20 owner encodings (script VM)', () => {
    let mainAddress: string;
    let mainPubKey: { prefix: string; xOnlyPubKey: PubKey };
    let walletScript: string;

    before(async () => {
        loadAllArtifacts();
        mainAddress = await testSigner.getAddress();
        mainPubKey = {
            prefix: isP2TR(mainAddress) ? '' : pubKeyPrefix(await testSigner.getPublicKey()),
            xOnlyPubKey: PubKey(catToXOnly(await testSigner.getPublicKey(), isP2TR(mainAddress))),
        };
        walletScript = toTokenAddress(mainAddress);
    });

    async function fundGuard(tokenScript: string): Promise<CAT20GuardCovenant> {
        const guardState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        guardState.tokenScripts[0] = tokenScript;
        guardState.deployerAddr = walletScript;
        const guard = new CAT20GuardCovenant(guardState, undefined, 'guard1TokenType');
        const fund = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(guard, 1e8);
        fund.combine(ExtPsbt.fromHex(await testSigner.signPsbt(fund.seal().toHex(), fund.psbtOptions()))).finalizeAllInputs();
        return guard;
    }

    type TokenIn = { traced: TracedCAT20Token; ownerInput?: number };

    /**
     * Spend `inputs` (token inputs 0..n-1, guard1 at n, wallet fee input at n+1)
     * into `outputs` (token outputs at 1..m after the state root, then change).
     * A token input without `ownerInput` is spent by the wallet key; one with
     * `ownerInput` is contract-owned and names that input index as its owner.
     */
    async function transferWithGuard1(
        inputs: TokenIn[],
        outputs: { ownerAddr: string; amount: bigint }[],
        tokenScript: string,
        minterAddr: string,
    ): Promise<{ psbt: ExtPsbt; verify: (boolean | string)[] }> {
        const guard = await fundGuard(tokenScript);
        const guardIdx = inputs.length;
        const feeIdx = inputs.length + 1;
        const psbt = new ExtPsbt();
        for (const inp of inputs) psbt.addCovenantInput(inp.traced.token);
        psbt.addCovenantInput(guard);
        psbt.spendUTXO(getDummyUtxo(mainAddress));
        const outs = outputs.map((o) => new CAT20Covenant(minterAddr, { ownerAddr: o.ownerAddr, amount: o.amount }));
        for (const o of outs) psbt.addCovenantOutput(o, Postage.TOKEN_POSTAGE);
        psbt.change(mainAddress, 0);

        const witnesses: Witness[] = [];
        const contracts: CAT20[] = [];
        let cg: CAT20Guard1TokenType | CAT20Guard2TokenTypes | undefined;
        const makeInvoke = (i: number) => (contract: CAT20, cur: ExtPsbt) => {
            const inp = inputs[i];
            const args =
                inp.ownerInput === undefined
                    ? {
                          userPubKeyPrefix: mainPubKey.prefix,
                          userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                          userSig: cur.getSig(i, { address: mainAddress }),
                          contractInputIndexVal: -1n,
                      }
                    : {
                          userPubKeyPrefix: toByteString(''),
                          userXOnlyPubKey: toByteString('') as PubKey,
                          userSig: toByteString('') as Sig,
                          contractInputIndexVal: BigInt(inp.ownerInput),
                      };
            contract.unlock(
                args,
                guard.state,
                BigInt(guardIdx),
                getBackTraceInfo(inp.traced.trace.prevTxHex, inp.traced.trace.prevPrevTxHex, inp.traced.trace.prevTxInput),
            );
            contracts[i] = contract;
            witnesses[i] = contract.methodCallToWitness();
        };
        const gInvoke = (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, cur: ExtPsbt) => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(cur.txOutputs.slice(1).map((o) => toByteString(uint8ArrayToHex(o.script))), ownerAddrOrScripts, 0);
            applyArray(outs.map((o) => o.state.ownerAddr), ownerAddrOrScripts, 0);
            const outputTokens = fill(0n, STATE_OUTPUT_COUNT_MAX);
            applyArray(outs.map((o) => o.state.amount), outputTokens, 0);
            const tokenScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray(outs.map(() => 0n), tokenScriptIndexes, 0);
            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(getOutputSatoshisList(cur).slice(1), outputSatoshis, 0);
            const ftStates = fill({ ownerAddr: toByteString(''), amount: 0n }, TX_INPUT_COUNT_MAX);
            applyArray(inputs.map((x) => x.traced.token.state), ftStates, 0);
            unlockCAT20Guard(contract, ownerAddrOrScripts, outputTokens, tokenScriptIndexes, outputSatoshis, ftStates,
                BigInt(cur.txOutputs.length - 1), {
                    userPubKeyPrefix: mainPubKey.prefix,
                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                    userSig: cur.getSig(guardIdx, { address: mainAddress }),
                    contractInputIndexVal: -1n,
                });
            cg = contract;
            witnesses[guardIdx] = contract.methodCallToWitness();
        };
        inputs.forEach((inp, i) => psbt.updateCovenantInput(i, inp.traced.token, { invokeMethod: makeInvoke(i) }));
        psbt.updateCovenantInput(guardIdx, guard, { invokeMethod: gInvoke });
        psbt.combine(ExtPsbt.fromHex(await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions())));
        inputs.forEach((_, i) => makeInvoke(i)(contracts[i], psbt));
        gInvoke(cg!, psbt);
        for (let i = 0; i <= guardIdx; i++) {
            psbt.finalizeInput(i, () => ({ finalScriptWitness: witnessStackToScriptWitness(witnesses[i]) }));
        }
        psbt.finalizeInput(feeIdx);
        const verify: (boolean | string)[] = [];
        for (let i = 0; i <= guardIdx; i++) verify.push(bvmVerify(psbt, i));
        return { psbt, verify };
    }

    /** A real, traced token UTXO whose state owner is `ownerAddr` (built by hand, no SDK recipient guard). */
    async function tokenOwnedBy(seed: TestFt, from: TracedCAT20Token, ownerAddr: string, amount: bigint): Promise<TracedCAT20Token> {
        const tokenScript = from.token.lockingScriptHex;
        const built = await transferWithGuard1([{ traced: from }], [{ ownerAddr, amount }], tokenScript, from.token.minterAddr);
        expect(built.verify).to.deep.equal([true, true]);
        const tx = built.psbt.extractTransaction();
        await testChainProvider.broadcast(tx.toHex());
        const utxo = built.psbt.getStatefulCovenantUtxo(1);
        const [traced] = await CAT20Covenant.backtrace(
            [{ minterAddr: seed.generater.deployInfo.minterAddr, ...utxo, state: { ownerAddr, amount } }],
            testChainProvider,
        );
        return traced;
    }

    it('contract owner uses a sibling token input', async () => {
        const seed = await createFt([1000n, 1000n], mainAddress, 'va');
        const tokenScript = seed.tracedUtxos[0].token.lockingScriptHex;
        const V = await tokenOwnedBy(seed, seed.tracedUtxos[0], sha256(tokenScript), 1000n);
        const U = seed.tracedUtxos[1];
        expect(V.token.state.ownerAddr).to.equal(sha256(tokenScript));
        expect(V.token.lockingScriptHex).to.equal(tokenScript);

        const spent = await transferWithGuard1(
            [{ traced: V, ownerInput: 1 }, { traced: U }],
            [{ ownerAddr: walletScript, amount: 2000n }],
            tokenScript,
            V.token.minterAddr,
        );
        expect(spent.verify).to.deep.equal([true, true, true]);
    });

    it('22-byte owner spends with the matching key', async () => {
        const seed = await createFt([1000n], mainAddress, 'vb');
        const tokenScript = seed.tracedUtxos[0].token.lockingScriptHex;
        const owner22 = toByteString('0014') + hash160(toByteString('02') + mainPubKey.xOnlyPubKey);
        const utxo = await seed.generater.mintTokenToHash160(owner22, 1000n);
        const [W] = await CAT20Covenant.backtrace(
            [{ minterAddr: seed.generater.deployInfo.minterAddr, ...utxo }],
            testChainProvider,
        );
        expect(W.token.state.ownerAddr).to.equal(owner22);

        const guard = await fundGuard(tokenScript);
        const psbt = new ExtPsbt();
        psbt.addCovenantInput(W.token); // 0
        psbt.addCovenantInput(guard); // 1
        psbt.spendUTXO(getDummyUtxo(mainAddress)); // 2
        const out = new CAT20Covenant(W.token.minterAddr, { ownerAddr: walletScript, amount: 1000n });
        psbt.addCovenantOutput(out, Postage.TOKEN_POSTAGE);
        psbt.change(mainAddress, 0);

        const witnesses: Witness[] = [];
        let cw: CAT20 | undefined;
        let cg: CAT20Guard1TokenType | CAT20Guard2TokenTypes | undefined;
        const wInvoke = (contract: CAT20, cur: ExtPsbt) => {
            contract.unlock(
                {
                    userPubKeyPrefix: toByteString('02'),
                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                    userSig: cur.getSig(0, { address: mainAddress }),
                    contractInputIndexVal: -1n,
                },
                guard.state,
                1n,
                getBackTraceInfo(W.trace.prevTxHex, W.trace.prevPrevTxHex, W.trace.prevTxInput),
            );
            cw = contract;
            witnesses[0] = contract.methodCallToWitness();
        };
        const gInvoke = (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, cur: ExtPsbt) => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(cur.txOutputs.slice(1).map((o) => toByteString(uint8ArrayToHex(o.script))), ownerAddrOrScripts, 0);
            applyArray([out.state.ownerAddr], ownerAddrOrScripts, 0);
            const outputTokens = fill(0n, STATE_OUTPUT_COUNT_MAX);
            applyArray([out.state.amount], outputTokens, 0);
            const tokenScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([0n], tokenScriptIndexes, 0);
            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(getOutputSatoshisList(cur).slice(1), outputSatoshis, 0);
            const ftStates = fill({ ownerAddr: toByteString(''), amount: 0n }, TX_INPUT_COUNT_MAX);
            applyArray([W.token.state], ftStates, 0);
            unlockCAT20Guard(contract, ownerAddrOrScripts, outputTokens, tokenScriptIndexes, outputSatoshis, ftStates,
                BigInt(cur.txOutputs.length - 1), {
                    userPubKeyPrefix: mainPubKey.prefix,
                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                    userSig: cur.getSig(1, { address: mainAddress }),
                    contractInputIndexVal: -1n,
                });
            cg = contract;
            witnesses[1] = contract.methodCallToWitness();
        };
        psbt.updateCovenantInput(0, W.token, { invokeMethod: wInvoke });
        psbt.updateCovenantInput(1, guard, { invokeMethod: gInvoke });
        psbt.combine(ExtPsbt.fromHex(await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions())));
        wInvoke(cw!, psbt);
        gInvoke(cg!, psbt);
        for (let i = 0; i <= 1; i++) {
            psbt.finalizeInput(i, () => ({ finalScriptWitness: witnessStackToScriptWitness(witnesses[i]) }));
        }
        psbt.finalizeInput(2);
        expect([0, 1].map((i) => bvmVerify(psbt, i))).to.deep.equal([true, true]);
    });
});
