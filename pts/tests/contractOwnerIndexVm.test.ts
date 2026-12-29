import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import {
    CAT20,
    CAT20ClosedMinter,
    CAT20ClosedMinterCovenant,
    CAT20Covenant,
    CAT20Guard1TokenType,
    CAT20Guard2TokenTypes,
    CAT20GuardCovenant,
    CAT721,
    CAT721Covenant,
    CAT721Guard,
    CAT721GuardCovenant,
    CAT721StateLib,
    Postage,
    TracedCAT20Token,
    TracedCAT721Token,
    addrToP2trLockingScript,
    catToXOnly,
    getDummyUtxo,
    isP2TR,
    pubKeyPrefix,
    satoshiToHex,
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
    sha256,
    toByteString,
    uint8ArrayToHex,
} from '@scrypt-inc/scrypt-ts-btc';
import { psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import { loadAllArtifacts } from './features/cat20/utils';
import { testSigner } from './utils/testSigner';
import { testChainProvider } from './utils/testProvider';
import { createFt } from './utils/testFTGenerater';
import { createNft } from './utils/testNFTGenerater';
import { applyArray, getOutputSatoshisList } from './utils/txHelper';

const { witnessStackToScriptWitness } = psbtutils;

/**
 * Contract-owner input check (script VM): a contract-owned token spent with
 *   input 0 = the token, input 1 = the guard, input 2 = a P2TR input of the
 *   test wallet (a real, signed input whose script is the "other contract").
 * The token names its owning input through contractInputIndexVal:
 * - input 2, owner = sha256(its script)       -> accepted on both layers;
 * - input 0, owner = sha256(the token script) -> rejected;
 * - input 1, owner = sha256(the guard script) -> rejected.
 * In every case the named input's script does hash to the owner, so the
 * hash comparison itself would pass; only the index rule decides.
 */

type Built = { psbt: ExtPsbt; witnesses: Witness[]; namedScript: string };

const TOKEN_INPUT = 0;
const GUARD_INPUT = 1;
const OTHER_INPUT = 2;

describe('the owning contract input is another input (script VM)', () => {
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

    function finalizeWithWitnesses(built: Built): void {
        for (let i = 0; i <= GUARD_INPUT; i++) {
            built.psbt.finalizeInput(i, () => ({
                finalScriptWitness: witnessStackToScriptWitness(built.witnesses[i]),
            }));
        }
        // the wallet's own key-path input
        built.psbt.finalizeInput(OTHER_INPUT);
    }

    // ---------------------------------------------------------------- CAT20
    async function cat20TokenOwnedBy(owner: (tokenScript: string) => string): Promise<TracedCAT20Token> {
        const seed = await createFt([1000n], mainAddress, 'o');
        const tokenScript = seed.tracedUtxos[0].token.lockingScriptHex;
        const { deployInfo } = seed.generater;
        const reveal = deployInfo.revealTx;
        const revealTxHex = reveal.extractTransaction().toHex();
        const genesisTxHex = deployInfo.genesisTx.extractTransaction().toHex();
        const minterUtxo = {
            txId: reveal.extractTransaction().getId(),
            outputIndex: 1,
            script: addrToP2trLockingScript(deployInfo.minterAddr),
            satoshis: Postage.MINTER_POSTAGE,
            txHashPreimage: reveal.txHashPreimage(),
            txoStateHashes: reveal.getTxoStateHashes(),
            state: { tokenScript: addrToP2trLockingScript(deployInfo.tokenAddr) },
        };
        const minter = new CAT20ClosedMinterCovenant(deployInfo.tokenId, mainAddress, deployInfo.metadata, minterUtxo.state).bindToUtxo(
            minterUtxo,
        );
        const token = new CAT20Covenant(deployInfo.minterAddr, { ownerAddr: owner(tokenScript), amount: 1000n });
        const psbt = new ExtPsbt()
            .addCovenantOutput(token, Postage.TOKEN_POSTAGE)
            .addCovenantInput(minter)
            .spendUTXO(getDummyUtxo(mainAddress))
            .change(mainAddress, 1);
        const pubkey = await testSigner.getPublicKey();
        let minterContract: CAT20ClosedMinter;
        let witness: Witness;
        const invoke = (contract: CAT20ClosedMinter, cur: ExtPsbt) => {
            contract.mint(
                token.state,
                mainPubKey.prefix,
                mainPubKey.xOnlyPubKey,
                cur.getSig(0, { publicKey: pubkey }),
                satoshiToHex(0n),
                satoshiToHex(BigInt(Postage.TOKEN_POSTAGE)),
                getBackTraceInfo(revealTxHex, genesisTxHex, 0),
            );
            minterContract = contract;
            witness = contract.methodCallToWitness();
        };
        psbt.updateCovenantInput(0, minter, { invokeMethod: invoke });
        psbt.combine(ExtPsbt.fromHex(await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions())));
        invoke(minterContract!, psbt);
        for (let i = 1; i < psbt.txInputs.length; i++) psbt.finalizeInput(i);
        psbt.finalizeInput(0, () => ({ finalScriptWitness: witnessStackToScriptWitness(witness) }));
        await testChainProvider.broadcast(psbt.extractTransaction().toHex());
        const utxo = { ...psbt.getStatefulCovenantUtxo(1), state: token.state };
        const [traced] = await CAT20Covenant.backtrace(
            [{ minterAddr: deployInfo.minterAddr, ...utxo }],
            testChainProvider,
        );
        return traced;
    }

    async function buildCat20(traced: TracedCAT20Token, namedInput: number): Promise<Built> {
        const guardState = CAT20GuardCovenant.createEmptyState('00'.repeat(34));
        guardState.tokenScripts[0] = traced.token.lockingScriptHex;
        guardState.deployerAddr = walletScript;
        const guard = new CAT20GuardCovenant(guardState, undefined, 'guard1TokenType');
        {
            const fund = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(guard, 1e8);
            fund.combine(ExtPsbt.fromHex(await testSigner.signPsbt(fund.seal().toHex(), fund.psbtOptions()))).finalizeAllInputs();
        }

        const psbt = new ExtPsbt();
        psbt.addCovenantInput(traced.token);
        psbt.addCovenantInput(guard);
        psbt.spendUTXO(getDummyUtxo(mainAddress));
        const out = new CAT20Covenant(traced.token.minterAddr, { ownerAddr: walletScript, amount: traced.token.state.amount });
        psbt.addCovenantOutput(out, Postage.TOKEN_POSTAGE);
        psbt.change(mainAddress, 0);

        const witnesses: Witness[] = [];
        let namedScript = '';
        let tokenContract: CAT20;
        let guardContract: CAT20Guard1TokenType | CAT20Guard2TokenTypes;
        const tokenInvoke = (contract: CAT20, _cur: ExtPsbt) => {
            namedScript = contract.ctx.spentScripts[namedInput];
            contract.unlock(
                {
                    userPubKeyPrefix: toByteString(''),
                    userXOnlyPubKey: toByteString('') as PubKey,
                    userSig: toByteString('') as Sig,
                    contractInputIndexVal: BigInt(namedInput),
                },
                guardState,
                BigInt(GUARD_INPUT),
                getBackTraceInfo(traced.trace.prevTxHex, traced.trace.prevPrevTxHex, traced.trace.prevTxInput),
            );
            tokenContract = contract;
            witnesses[TOKEN_INPUT] = contract.methodCallToWitness();
        };
        const guardInvoke = (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, cur: ExtPsbt) => {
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
            applyArray([traced.token.state], ftStates, 0);
            unlockCAT20Guard(contract, ownerAddrOrScripts, outputTokens, tokenScriptIndexes, outputSatoshis, ftStates,
                BigInt(cur.txOutputs.length - 1), {
                    userPubKeyPrefix: mainPubKey.prefix,
                    userXOnlyPubKey: mainPubKey.xOnlyPubKey,
                    userSig: cur.getSig(GUARD_INPUT, { address: mainAddress }),
                    contractInputIndexVal: -1n,
                });
            guardContract = contract;
            witnesses[GUARD_INPUT] = contract.methodCallToWitness();
        };
        psbt.updateCovenantInput(TOKEN_INPUT, traced.token, { invokeMethod: tokenInvoke });
        psbt.updateCovenantInput(GUARD_INPUT, guard, { invokeMethod: guardInvoke });
        psbt.combine(ExtPsbt.fromHex(await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions())));
        tokenInvoke(tokenContract!, psbt);
        guardInvoke(guardContract!, psbt);
        return { psbt, witnesses, namedScript };
    }

    // --------------------------------------------------------------- CAT721
    async function cat721NftOwnedBy(owner: (nftScript: string) => string): Promise<TracedCAT721Token> {
        const seed = await createNft('o', 1, mainAddress);
        const nftScript = seed.tracedUtxos[0].nft.lockingScriptHex;
        const utxo = await seed.generater.mintNftToHash160(owner(nftScript));
        const [traced] = await CAT721Covenant.backtrace(
            [{ minterAddr: seed.generater.deployInfo.minterAddr, ...utxo }],
            testChainProvider,
        );
        return traced;
    }

    async function buildCat721(traced: TracedCAT721Token, namedInput: number): Promise<Built> {
        const guardState = CAT721Guard.createEmptyState();
        guardState.nftScripts[0] = traced.nft.lockingScriptHex;
        guardState.nftScriptIndexes[0] = 0n;
        guardState.inputStateHashes[0] = CAT721StateLib.stateHash(traced.nft.state);
        const guard = new CAT721GuardCovenant(guardState);
        {
            const fund = new ExtPsbt().spendUTXO(getDummyUtxo(mainAddress)).addCovenantOutput(guard, 1e8);
            fund.combine(ExtPsbt.fromHex(await testSigner.signPsbt(fund.seal().toHex(), fund.psbtOptions()))).finalizeAllInputs();
        }

        const psbt = new ExtPsbt({ forceAddStateRootHashOutput: true });
        psbt.addCovenantInput(traced.nft);
        psbt.addCovenantInput(guard);
        psbt.spendUTXO(getDummyUtxo(mainAddress));
        const outState = { ownerAddr: walletScript, localId: traced.nft.state.localId };
        const out = new CAT721Covenant(traced.nft.minterAddr, outState);
        psbt.addCovenantOutput(out, Postage.NFT_POSTAGE);

        const witnesses: Witness[] = [];
        let namedScript = '';
        let nftContract: CAT721;
        let guardContract: CAT721Guard;
        const nftInvoke = (contract: CAT721, _cur: ExtPsbt) => {
            namedScript = contract.ctx.spentScripts[namedInput];
            contract.unlock(
                {
                    userPubKeyPrefix: toByteString(''),
                    userXOnlyPubKey: toByteString('') as PubKey,
                    userSig: toByteString('') as Sig,
                    contractInputIndexVal: BigInt(namedInput),
                },
                guardState,
                BigInt(GUARD_INPUT),
                getBackTraceInfo(traced.trace.prevTxHex, traced.trace.prevPrevTxHex, traced.trace.prevTxInput),
            );
            nftContract = contract;
            witnesses[TOKEN_INPUT] = contract.methodCallToWitness();
        };
        const guardInvoke = (contract: CAT721Guard, cur: ExtPsbt) => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(cur.txOutputs.slice(1).map((o) => toByteString(uint8ArrayToHex(o.script))), ownerAddrOrScripts, 0);
            applyArray([outState.ownerAddr], ownerAddrOrScripts, 0);
            const outputLocalIds = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([outState.localId], outputLocalIds, 0);
            const nftScriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([0n], nftScriptIndexes, 0);
            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(getOutputSatoshisList(cur).slice(1), outputSatoshis, 0);
            const nftStates = fill({ ownerAddr: toByteString(''), localId: 0n }, TX_INPUT_COUNT_MAX);
            applyArray([traced.nft.state], nftStates, 0);
            contract.unlock(ownerAddrOrScripts, outputLocalIds, nftScriptIndexes, outputSatoshis, nftStates,
                BigInt(cur.txOutputs.length - 1));
            guardContract = contract;
            witnesses[GUARD_INPUT] = contract.methodCallToWitness();
        };
        psbt.updateCovenantInput(TOKEN_INPUT, traced.nft, { invokeMethod: nftInvoke });
        psbt.updateCovenantInput(GUARD_INPUT, guard, { invokeMethod: guardInvoke });
        psbt.combine(ExtPsbt.fromHex(await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions())));
        nftInvoke(nftContract!, psbt);
        guardInvoke(guardContract!, psbt);
        return { psbt, witnesses, namedScript };
    }

    const cases = [
        {
            name: 'CAT20',
            owned: (owner: (s: string) => string) => cat20TokenOwnedBy(owner),
            build: (t: unknown, i: number) => buildCat20(t as TracedCAT20Token, i),
            guardScript: () => new CAT20GuardCovenant().lockingScriptHex,
            ownerOf: (t: unknown) => (t as TracedCAT20Token).token.state.ownerAddr,
        },
        {
            name: 'CAT721',
            owned: (owner: (s: string) => string) => cat721NftOwnedBy(owner),
            build: (t: unknown, i: number) => buildCat721(t as TracedCAT721Token, i),
            guardScript: () => new CAT721GuardCovenant().lockingScriptHex,
            ownerOf: (t: unknown) => (t as TracedCAT721Token).nft.state.ownerAddr,
        },
    ];

    for (const c of cases) {
        describe(c.name, () => {
            it('control: owner = sha256(script of input 2), named input 2 -> passes both layers', async () => {
                const traced = await c.owned(() => sha256(walletScript));
                const built = await c.build(traced, OTHER_INPUT);
                expect(sha256(built.namedScript)).to.equal(sha256(walletScript));
                built.psbt.finalizeAllInputs();
                expect(bvmVerify(built.psbt, TOKEN_INPUT)).to.equal(true);
                expect(bvmVerify(built.psbt, GUARD_INPUT)).to.equal(true);
            });

            it('owner = sha256(token script), named input = the token input -> rejected on both layers', async () => {
                const traced = await c.owned((tokenScript) => sha256(tokenScript));
                const sim = await c.build(traced, TOKEN_INPUT);
                expect(sha256(sim.namedScript)).to.equal(c.ownerOf(traced));
                expect(() => sim.psbt.finalizeAllInputs()).to.throw('Execution failed');
                const vm = await c.build(traced, TOKEN_INPUT);
                finalizeWithWitnesses(vm);
                expect(bvmVerify(vm.psbt, TOKEN_INPUT)).to.not.equal(true);
            });

            it('owner = sha256(guard script), named input = the guard input -> rejected on both layers', async () => {
                const traced = await c.owned(() => sha256(c.guardScript()));
                const sim = await c.build(traced, GUARD_INPUT);
                expect(sha256(sim.namedScript)).to.equal(c.ownerOf(traced));
                expect(() => sim.psbt.finalizeAllInputs()).to.throw('Execution failed');
                const vm = await c.build(traced, GUARD_INPUT);
                finalizeWithWitnesses(vm);
                expect(bvmVerify(vm.psbt, TOKEN_INPUT)).to.not.equal(true);
            });
        });
    }
});
