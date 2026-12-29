// Fixture generator for guard2 witness regression test vectors:
// prints the raw hex of a guard2 deploy tx and a bvm-verified guard2-spending
// burn tx, mirroring tests/ftGuard2Deployer.test.ts.
import * as dotenv from 'dotenv';
dotenv.config();
import { Psbt } from '@scrypt-inc/bitcoinjs-lib';
import {
    bvmVerify,
    ExtPsbt,
    PubKey,
    Ripemd160,
    fill,
    getBackTraceInfo,
    STATE_OUTPUT_COUNT_MAX,
    toByteString,
    TX_INPUT_COUNT_MAX,
    type FixedArray,
    type Int32,
    type ByteString,
} from '@scrypt-inc/scrypt-ts-btc';
import {
    CAT20,
    CAT20Covenant,
    CAT20Guard1TokenType,
    CAT20Guard2TokenTypes,
    CAT20Utxo,
    Postage,
    unlockCAT20Guard,
    catToXOnly,
    toTokenAddress,
    type CAT20State,
} from '@pearl/cat-sdk';
import { testSigner } from './utils/testSigner';
import { TestFTGenerater } from './utils/testFTGenerater';
import { testChainProvider, testUtxoProvider } from './utils/testProvider';
import { loadAllArtifacts } from './features/cat20/utils';

async function main() {
    loadAllArtifacts();
    const address = await testSigner.getAddress();
    const pubkey = await testSigner.getPublicKey();
    const owner = Ripemd160(toTokenAddress(address));
    const metadata = {
        name: 'g', symbol: 'G', decimals: 0, max: 21000000n, limit: 1000n, premine: 3150000n, preminerAddr: owner, minterMd5: '',
    };
    const gen = await TestFTGenerater.init(metadata as never);
    const tokens: CAT20Utxo[] = [];
    for (let i = 0; i < 2; i++) tokens.push(await gen.mintTokenToHash160(owner, 100n + BigInt(i)));

    const traced = await CAT20Covenant.backtrace(
        tokens.map((u) => ({ ...u, minterAddr: gen.deployInfo.minterAddr })),
        testChainProvider,
    );
    const { guard } = CAT20Covenant.createBurnGuard(
        traced.map((t, i) => ({ token: t.token, inputIndex: i })),
        toTokenAddress(address),
    );
    const fee = (await testUtxoProvider.getUtxos(address)).sort((a, b) => b.satoshis - a.satoshis)[0];
    const gPsbt = new ExtPsbt().spendUTXO([fee]).addCovenantOutput(guard, Postage.GUARD_POSTAGE).change(address, 1).seal();
    const gSigned = await testSigner.signPsbt(gPsbt.toHex(), gPsbt.psbtOptions());
    gPsbt.combine(Psbt.fromHex(gSigned)).finalizeAllInputs();
    await testChainProvider.broadcast(gPsbt.extractTransaction().toHex());
    guard.bindToUtxo(gPsbt.getStatefulCovenantUtxo(1));
    const feeOut = gPsbt.getUtxo(2);

    async function spend(): Promise<string> {
        const psbt = new ExtPsbt();
        const inputs = traced;
        for (const t of inputs) psbt.addCovenantInput(t.token);
        const guardIndex = inputs.length;
        psbt.addCovenantInput(guard, 'guard2TokenTypes').spendUTXO([feeOut]);
        psbt.addOutput({ script: psbt.stateHashRootScript, value: 0n });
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
                        guard.state!,
                        BigInt(guardIndex),
                        getBackTraceInfo(t.trace.prevTxHex, t.trace.prevPrevTxHex, t.trace.prevTxInput),
                    );
                },
            });
        });
        const states = fill<CAT20State, typeof TX_INPUT_COUNT_MAX>({ ownerAddr: toByteString(''), amount: 0n }, TX_INPUT_COUNT_MAX);
        inputs.forEach((t, i) => (states[i] = t.token.state!));
        psbt.updateCovenantInput(guardIndex, guard, {
            contractAlias: 'guard2TokenTypes',
            invokeMethod: (contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes, cur: ExtPsbt) => {
                const n = cur.txOutputs.length - 1;
                const owners = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
                const sats = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
                const amounts = fill(0n, STATE_OUTPUT_COUNT_MAX);
                const indexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
                const list = cur.getOutputSatoshisList();
                for (let i = 0; i < n; i++) {
                    owners[i] = Buffer.from(cur.txOutputs[i + 1].script).toString('hex');
                    sats[i] = list[i + 1];
                }
                unlockCAT20Guard(
                    contract,
                    owners as FixedArray<ByteString, typeof STATE_OUTPUT_COUNT_MAX>,
                    amounts as FixedArray<Int32, typeof STATE_OUTPUT_COUNT_MAX>,
                    indexes as FixedArray<Int32, typeof STATE_OUTPUT_COUNT_MAX>,
                    sats as FixedArray<ByteString, typeof STATE_OUTPUT_COUNT_MAX>,
                    states,
                    BigInt(n),
                    {
                        userPubKeyPrefix: '',
                        userXOnlyPubKey: PubKey(catToXOnly(pubkey, true)),
                        userSig: cur.getSig(guardIndex, { address }),
                        contractInputIndexVal: -1n,
                    },
                );
            },
        });
        psbt.seal();
        const signed = await testSigner.signPsbt(psbt.toHex(), psbt.psbtOptions());
        psbt.combine(Psbt.fromHex(signed)).finalizeAllInputs();
        for (let i = 0; i < psbt.txInputs.length; i++) {
            const r = bvmVerify(psbt, i);
            if (r !== true) throw new Error(`input ${i} rejected: ${r}`);
        }
        return psbt.extractTransaction().toHex();
    }

    console.log('GUARD_DEPLOY_HEX=' + gPsbt.extractTransaction().toHex());
    console.log('BURN_HEX=' + (await spend()));
    console.log('GUARD_TOKEN_SCRIPTS=' + JSON.stringify(guard.state!.tokenScripts));
    console.log('GUARD_AMOUNTS=' + JSON.stringify(guard.state!.tokenAmounts.map((a: bigint) => a.toString())));
    console.log('GUARD_BURN=' + JSON.stringify(guard.state!.tokenBurnAmounts.map((a: bigint) => a.toString())));
    console.log('GUARD_SCRIPT_INDEXES=' + JSON.stringify(guard.state!.tokenScriptIndexes.map((a: bigint) => a.toString())));
    console.log('GUARD_DEPLOYER=' + guard.state!.deployerAddr);
}

main().then(() => process.exit(0), (e) => { console.error(e); process.exit(1); });
