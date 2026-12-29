/**
 * Forging CAT20 outputs out of thin air must be unspendable.
 *
 * The CAT20 covenant's anti-forgery check is `backtraceToScript` in
 * contracts/cat20/cat20.ts: the witness's backtrace info must tie the input
 * token's creating transaction to an input whose PREVOUT script is either the
 * minter script (a mint hop) or the token script itself (a transfer hop).
 * Anything else — an ordinary funding input, or a look-alike minter from a
 * different token — must be REJECTED BY THE INTERPRETER. The compiled
 * backtrace assertion returns the non-empty VM reason SCRIPT_ERR_VERIFY.
 * A fake UTXO at the REAL minter script passes that token check, so the
 * closed minter's own `backtraceToOutpoint` must reject its mint; the test
 * also proves the forged token spend is accepted when that barrier is bypassed.
 *
 * The forging/carrier transactions are UNSIGNED on purpose (txids are
 * witness-independent and the backtrace preimages derive from the unsigned
 * serialization). The attacker spend is hand-built the way
 * tests/ftGuard1BurnZero.test.ts builds its attack: the method calls record
 * their witnesses via `methodCallToWitness()`, the inputs are finalized by
 * ATTACHING those witnesses (no @method body ever runs, so the TS simulation
 * cannot be what rejects), and the verdict comes from bvmVerify on the input.
 * Controls cover the normal token constructor, the identical hand-built token
 * spend, and the identical hand-built mint from the real minter UTXO.
 */
import * as dotenv from 'dotenv';
dotenv.config();

import { expect, use } from 'chai';
import chaiAsPromised from 'chai-as-promised';
import {
    ExtPsbt,
    PubKey,
    Ripemd160,
    getBackTraceInfo,
    fill,
    toByteString,
    uint8ArrayToHex,
    STATE_OUTPUT_COUNT_MAX,
    TX_INPUT_COUNT_MAX,
    Witness,
    type UTXO,
} from '@scrypt-inc/scrypt-ts-btc';
import { Psbt, psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import {
    addrToP2trLockingScript,
    ClosedMinterCat20Meta,
    CAT20ClosedMinterUtxo,
    getDummyUtxo,
    Postage,
    catToXOnly,
    isP2TR,
    pubKeyPrefix,
    satoshiToHex,
    toTokenAddress,
} from '@pearl/cat-sdk';
import { CAT20ClosedMinterCovenant, CAT20Covenant, unlockCAT20Guard } from '../../../../src/covenants/index.js';
import { CAT20, CAT20ClosedMinter, CAT20State } from '../../../../src/contracts/index.js';
import { constructSingleSend } from '../../../../src/features/cat20/send/singleSend.js';
import { deployClosedMinterToken, loadAllArtifacts, mintClosedMinterToken } from '../utils';
import { testSigner } from '../../../utils/testSigner';
import { testChainProvider, testUtxoProvider } from '../../../utils/testProvider';
import { applyArray } from '../../../utils/txHelper';
import { expectAllInputsVerify, expectInputRejectedByVm } from '../../../utils/verify-helpers';

use(chaiAsPromised);

const { witnessStackToScriptWitness } = psbtutils;

describe('T1: forged CAT20 tokens are unspendable (cat20 backtrace check)', () => {
    let address: string;
    let pubkey: string;
    let metadata: ClosedMinterCat20Meta;
    let tokenId: string;
    let tokenAddr: string;
    let minterAddr: string;
    let genesisTxHex: string;
    let revealTxHex: string;
    let mintTxHex: string;
    let honestMinterUtxo: CAT20ClosedMinterUtxo;
    let honestUtxo: Record<string, unknown>;

    before(async function () {
        this.timeout(180_000);
        loadAllArtifacts();
        address = await testSigner.getAddress();
        pubkey = await testSigner.getPublicKey();
        metadata = { name: 't1', symbol: 'T1', decimals: 0, minterMd5: '' };
        const deploy = await deployClosedMinterToken(metadata);
        tokenId = deploy.tokenId;
        tokenAddr = deploy.tokenAddr;
        minterAddr = deploy.minterAddr;
        genesisTxHex = deploy.genesisTx.extractTransaction().toHex();
        revealTxHex = deploy.revealTx.extractTransaction().toHex();
        honestMinterUtxo = {
            txId: deploy.revealTx.extractTransaction().getId(),
            outputIndex: 1,
            script: addrToP2trLockingScript(minterAddr),
            satoshis: Postage.MINTER_POSTAGE,
            txHashPreimage: deploy.revealTx.txHashPreimage(),
            txoStateHashes: deploy.revealTx.getTxoStateHashes(),
            state: { tokenScript: addrToP2trLockingScript(tokenAddr) },
        };
        const honest = await mintClosedMinterToken(honestMinterUtxo, tokenId, metadata, 100n as never, true);
        const mintPsbt = honest.mintTx as ExtPsbt;
        mintTxHex = mintPsbt.extractTransaction().toHex();
        honestUtxo = mintPsbt.getStatefulCovenantUtxo(1) as unknown as Record<string, unknown>;
    });

    /** An UNSIGNED tx carrying a plain output — the hop the fake trace lands on. */
    function carrierTxWith(outputScript: string, value: bigint, firstInput: UTXO = getDummyUtxo(address)) {
        const carrier = new ExtPsbt({ network: 'pearl-testnet' as never });
        carrier.spendUTXO([firstInput]);
        carrier.addOutput({ script: Buffer.from(outputScript, 'hex') as never, value });
        carrier.seal();
        // unsigned: the id and the serialization are witness-independent
        return {
            hex: carrier.unsignedTx.toHex(),
            id: carrier.unsignedTx.getId(),
            outputIndex: 1,
            txHashPreimage: carrier.txHashPreimage(),
            txoStateHashes: carrier.getTxoStateHashes(),
        };
    }

    /** An UNSIGNED forging tx whose only special output is the fake CAT20 token. */
    function forgeTokenTx(state: { ownerAddr: string; amount: bigint }, firstInput: UTXO): { hex: string; utxo: Record<string, unknown>; inputIndex: number } {
        const forging = new ExtPsbt({ network: 'pearl-testnet' as never });
        forging.spendUTXO([firstInput]);
        forging.addCovenantOutput(new CAT20Covenant(minterAddr, state as never), Postage.TOKEN_POSTAGE);
        forging.change(address, 1);
        forging.seal();
        return {
            hex: forging.unsignedTx.toHex(),
            utxo: forging.getStatefulCovenantUtxo(1) as unknown as Record<string, unknown>,
            inputIndex: 0,
        };
    }

    /** A closed mint with a hand-attached minter witness and real issuer signature. */
    async function buildHandMadeMint(
        minterUtxo: CAT20ClosedMinterUtxo,
        spentMinterTxHex: string,
        minterPreTxHex: string,
        amount: bigint,
    ): Promise<ExtPsbt> {
        const minter = new CAT20ClosedMinterCovenant(tokenId, address, metadata, minterUtxo.state).bindToUtxo(minterUtxo);
        const receiver = Ripemd160(toTokenAddress(address));
        const token = new CAT20Covenant(minterAddr, { ownerAddr: receiver, amount });
        const psbt = new ExtPsbt()
            .addCovenantOutput(token, Postage.TOKEN_POSTAGE)
            .addCovenantInput(minter)
            .spendUTXO((await testUtxoProvider.getUtxos(address)).slice(0, 3))
            .change(address, 1);
        let minterContract: CAT20ClosedMinter;
        let witness: Witness;
        const invoke = (contract: CAT20ClosedMinter, curPsbt: ExtPsbt): void => {
            contract.mint(
                { ownerAddr: receiver, amount },
                isP2TR(address) ? '' : pubKeyPrefix(pubkey),
                PubKey(catToXOnly(pubkey, isP2TR(address))),
                curPsbt.getSig(0, { publicKey: pubkey }),
                satoshiToHex(0n),
                satoshiToHex(BigInt(Postage.TOKEN_POSTAGE)),
                getBackTraceInfo(spentMinterTxHex, minterPreTxHex, 0),
            );
            minterContract = contract;
            witness = contract.methodCallToWitness();
        };
        psbt.updateCovenantInput(0, minter, { invokeMethod: invoke });
        const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signed));
        invoke(minterContract!, psbt);
        for (let i = 1; i < psbt.txInputs.length; i += 1) {
            psbt.finalizeInput(i);
        }
        psbt.finalizeInput(0, () => ({ finalScriptWitness: witnessStackToScriptWitness(witness) }));
        return psbt;
    }

    /**
     * The hand-built attacker spend (ftGuard1BurnZero's shape): token + guard
     * covenant inputs, one token output, zero fee; witnesses captured from the
     * method calls and attached at finalize so no @method body executes.
     */
    async function buildHandMadeSpend(
        tokenUtxo: Record<string, unknown> & { state: { ownerAddr: string; amount: bigint } },
        trace: { prevTxHex: string; prevPrevTxHex: string; prevTxInput: number },
    ): Promise<ExtPsbt> {
        const token = new CAT20Covenant(minterAddr, tokenUtxo.state as never).bindToUtxo(tokenUtxo as never);
        const receiver = { address: toTokenAddress(address), amount: tokenUtxo.state.amount };
        const { guard, outputTokens } = CAT20Covenant.createTransferGuard(
            [{ token, inputIndex: 0 }],
            [{ ...receiver, outputIndex: 1 }],
            { address: toTokenAddress(address) },
            toTokenAddress(address),
        );
        // a real funded guard tx (this one signs and finalizes normally)
        const guardPsbt = new ExtPsbt({ network: 'pearl-testnet' as never })
            .spendUTXO((await testUtxoProvider.getUtxos(address)).slice(0, 3))
            .addCovenantOutput(guard, 1e8)
            .change(address, 1);
        guardPsbt.seal();
        const [signedGuard] = await testSigner.signPsbts([{ psbtHex: guardPsbt.toHex(), options: guardPsbt.psbtOptions() }]);
        const guardFinal = guardPsbt.combine(Psbt.fromHex(signedGuard)).finalizeAllInputs();
        guard.bindToUtxo(guardFinal.getStatefulCovenantUtxo(1));

        const psbt = new ExtPsbt();
        psbt.addCovenantInput(token);
        psbt.addCovenantInput(guard, guard.selectedAlias);
        const outputToken = outputTokens[0]!;
        psbt.addCovenantOutput(outputToken, Postage.TOKEN_POSTAGE);
        psbt.change(address, 0);

        const witnesses: Witness[] = [];
        const tweaked = isP2TR(address);
        let tokenContract: CAT20;
        let guardContract: { methodCallToWitness(): Witness };

        const tokenInvoke = (contract: CAT20, curPsbt: ExtPsbt): void => {
            contract.unlock(
                {
                    userPubKeyPrefix: tweaked ? '' : pubKeyPrefix(pubkey),
                    userXOnlyPubKey: PubKey(catToXOnly(pubkey, tweaked)),
                    userSig: curPsbt.getSig(0, { address }),
                    contractInputIndexVal: -1n,
                },
                guard.state,
                1n,
                getBackTraceInfo(trace.prevTxHex, trace.prevPrevTxHex, trace.prevTxInput),
            );
            tokenContract = contract;
            witnesses[0] = contract.methodCallToWitness();
        };

        const guardInvoke = (contract: never, curPsbt: ExtPsbt): void => {
            const ftStateArray = fill<CAT20State, typeof TX_INPUT_COUNT_MAX>({ ownerAddr: '', amount: 0n }, TX_INPUT_COUNT_MAX);
            ftStateArray[0] = token.state;
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            const outputScripts = curPsbt.txOutputs.slice(1).map((output) => toByteString(uint8ArrayToHex(output.script)));
            applyArray(outputScripts, ownerAddrOrScripts, 0);
            applyArray([outputToken.state.ownerAddr], ownerAddrOrScripts, 0);
            const tokenAmounts = fill(0n, STATE_OUTPUT_COUNT_MAX);
            applyArray([outputToken.state.amount], tokenAmounts, 0);
            const tokenScriptIndexArray = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([0n], tokenScriptIndexArray, 0);
            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(curPsbt.getOutputSatoshisList().slice(1), outputSatoshis, 0);
            unlockCAT20Guard(
                contract,
                ownerAddrOrScripts as never,
                tokenAmounts as never,
                tokenScriptIndexArray as never,
                outputSatoshis as never,
                ftStateArray as never,
                BigInt(curPsbt.txOutputs.length - 1),
                {
                    userPubKeyPrefix: tweaked ? '' : pubKeyPrefix(pubkey),
                    userXOnlyPubKey: PubKey(catToXOnly(pubkey, tweaked)),
                    userSig: curPsbt.getSig(1, { address }),
                    contractInputIndexVal: -1n,
                },
            );
            guardContract = contract as unknown as { methodCallToWitness(): Witness };
            witnesses[1] = guardContract.methodCallToWitness();
        };

        psbt.updateCovenantInput(0, token, { invokeMethod: tokenInvoke });
        psbt.updateCovenantInput(1, guard, { contractAlias: guard.selectedAlias, invokeMethod: guardInvoke });

        // First pass registers the signature requests. Re-invoking after the
        // signer answers replaces the placeholder signatures in both witnesses.
        const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(ExtPsbt.fromHex(signed));
        tokenInvoke(tokenContract!, psbt);
        guardInvoke(guardContract as never, psbt);

        // Attach the captured witnesses directly: no @method body runs at
        // finalization, so the TS simulation cannot be what rejects an attack.
        for (let i = 0; i <= 1; i += 1) {
            psbt.finalizeInput(i, () => ({ finalScriptWitness: witnessStackToScriptWitness(witnesses[i]) }));
        }
        return psbt;
    }

    it('control A: the HONEST token through the unpatched constructSingleSend verifies everywhere', async function () {
        this.timeout(120_000);
        const state = { ownerAddr: toTokenAddress(address), amount: 100n };
        const { guardPsbt, sendPsbt } = await constructSingleSend(
            testSigner,
            testUtxoProvider,
            testChainProvider,
            minterAddr,
            [{ ...honestUtxo, state } as never],
            [{ address: toTokenAddress(address), amount: 100n }],
            toTokenAddress(address),
            1,
        );
        const [signedGuard, signedSend] = await testSigner.signPsbts([
            { psbtHex: guardPsbt.toHex(), options: guardPsbt.psbtOptions() },
            { psbtHex: sendPsbt.toHex(), options: sendPsbt.psbtOptions() },
        ]);
        void signedGuard;
        expectAllInputsVerify(sendPsbt.combine(Psbt.fromHex(signedSend)).finalizeAllInputs());
    });

    it('control B: the HONEST token through the IDENTICAL hand-built path verifies everywhere', async function () {
        this.timeout(120_000);
        const state = { ownerAddr: toTokenAddress(address), amount: 100n };
        const spend = await buildHandMadeSpend(
            { ...honestUtxo, state } as never,
            { prevTxHex: mintTxHex, prevPrevTxHex: revealTxHex, prevTxInput: 0 },
        );
        expectAllInputsVerify(spend);
    });

    it('control C: the REAL minter UTXO through the IDENTICAL hand-built mint verifies everywhere', async function () {
        this.timeout(120_000);
        const mint = await buildHandMadeMint(honestMinterUtxo, revealTxHex, genesisTxHex, 100n);
        expectAllInputsVerify(mint);
    });

    it('a token forged from a plain funding input is unspendable: the interpreter rejects the backtrace', async function () {
        this.timeout(120_000);
        const carrier = carrierTxWith(addrToP2trLockingScript(address), 1000n);
        const forgingInput: UTXO = { txId: carrier.id, outputIndex: carrier.outputIndex, satoshis: 1000, script: addrToP2trLockingScript(address) } as never;
        const state = { ownerAddr: toTokenAddress(address), amount: 1_000_000n };
        const { hex, utxo, inputIndex } = forgeTokenTx(state, forgingInput);
        const spend = await buildHandMadeSpend(
            { ...utxo, state } as never,
            { prevTxHex: hex, prevPrevTxHex: carrier.hex, prevTxInput: inputIndex },
        );
        // the trace's hop lands on a plain P2TR script — neither minter nor token
        expectInputRejectedByVm(spend, 0, 'SCRIPT_ERR_VERIFY');
    });

    it('a look-alike minter from a DIFFERENT token does not pass for the real one', async function () {
        this.timeout(180_000);
        // a second token's minter script: real minter shape, different content
        const meta2 = { name: 't2', symbol: 'T2', decimals: 0, minterMd5: '' };
        const deploy2 = await deployClosedMinterToken(meta2);
        const fakeMinterScript = addrToP2trLockingScript(deploy2.minterAddr);
        const carrier = carrierTxWith(fakeMinterScript, 2000n);
        const forgingInput: UTXO = { txId: carrier.id, outputIndex: carrier.outputIndex, satoshis: 2000, script: fakeMinterScript } as never;
        const state = { ownerAddr: toTokenAddress(address), amount: 500n };
        const { hex, utxo, inputIndex } = forgeTokenTx(state, forgingInput);
        const spend = await buildHandMadeSpend(
            { ...utxo, state } as never,
            { prevTxHex: hex, prevPrevTxHex: carrier.hex, prevTxInput: inputIndex },
        );
        // the hop lands on a REAL minter script — of another token
        expectInputRejectedByVm(spend, 0, 'SCRIPT_ERR_VERIFY');
    });

    it('a fake UTXO at the REAL minter script is rejected by the minter, while its forged token spend is accepted by the token covenant', async function () {
        this.timeout(180_000);
        const parent = carrierTxWith(addrToP2trLockingScript(address), 5000n);
        const forging = new ExtPsbt({ network: 'pearl-testnet' as never })
            .spendUTXO([
                {
                    txId: parent.id,
                    outputIndex: parent.outputIndex,
                    satoshis: 5000,
                    script: addrToP2trLockingScript(address),
                } as UTXO,
            ])
            .addCovenantOutput(
                new CAT20ClosedMinterCovenant(tokenId, address, metadata, { tokenScript: addrToP2trLockingScript(tokenAddr) }),
                2000,
            )
            .change(address, 1)
            .seal();
        const carrierHex = forging.unsignedTx.toHex();
        const fakeMinterUtxo = {
            ...forging.getStatefulCovenantUtxo(1),
            state: { tokenScript: addrToP2trLockingScript(tokenAddr) },
        } as CAT20ClosedMinterUtxo;
        const forgedMint = await buildHandMadeMint(fakeMinterUtxo, carrierHex, parent.hex, 500n);

        // The real issuer signature and every other argument are honest. Only
        // the minter's genesis-outpoint lineage check rejects this mint.
        expectInputRejectedByVm(forgedMint, 0, 'SCRIPT_ERR_VERIFY');

        // CAT20 itself sees a prevout at its real minter script and accepts.
        // The minter check above is therefore the only barrier to this token.
        const state = { ownerAddr: toTokenAddress(address), amount: 500n };
        const forgedTokenUtxo = forgedMint.getStatefulCovenantUtxo(1) as unknown as Record<string, unknown>;
        const tokenSpend = await buildHandMadeSpend(
            { ...forgedTokenUtxo, state } as never,
            { prevTxHex: forgedMint.extractTransaction().toHex(), prevPrevTxHex: carrierHex, prevTxInput: 0 },
        );
        expectAllInputsVerify(tokenSpend);
    });
});
