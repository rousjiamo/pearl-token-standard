import * as dotenv from 'dotenv';
dotenv.config();

import { expect } from 'chai';
import {
    ExtPsbt,
    PubKey,
    Ripemd160,
    Witness,
    fill,
    getBackTraceInfo,
    toByteString,
    uint8ArrayToHex,
    STATE_OUTPUT_COUNT_MAX,
    TX_INPUT_COUNT_MAX,
    type UTXO,
} from '@scrypt-inc/scrypt-ts-btc';
import { Psbt, psbtutils } from '@scrypt-inc/bitcoinjs-lib';
import {
    CAT721,
    CAT721Covenant,
    CAT721Guard,
    CAT721State,
    CAT721Utxo,
    Postage,
    addrToP2trLockingScript,
    catToXOnly,
    getDummyUtxo,
    isP2TR,
    pubKeyPrefix,
    toTokenAddress,
} from '@pearl/cat-sdk';
import { loadAllArtifacts } from '../utils';
import { testSigner } from '../../../utils/testSigner';
import { applyArray, getOutputSatoshisList } from '../../../utils/txHelper';
import { expectAllInputsVerify, expectInputRejectedByVm } from '../../../utils/verify-helpers';
import { TestNFTGenerater, createNft, type TestNft } from '../../../utils/testNFTGenerater';

const { witnessStackToScriptWitness } = psbtutils;

type Trace = { prevTxHex: string; prevPrevTxHex: string; prevTxInput: number };

describe('T6: forged CAT721 NFTs are unspendable', () => {
    let address: string;
    let pubkey: string;
    let tokenReceiverAddr: string;
    let minterAddr: string;
    let honest: TestNft;

    before(async function () {
        this.timeout(180_000);
        loadAllArtifacts();
        address = await testSigner.getAddress();
        pubkey = await testSigner.getPublicKey();
        tokenReceiverAddr = Ripemd160(toTokenAddress(address));
        honest = await createNft('t6', 1, address);
        minterAddr = honest.generater.deployInfo.minterAddr;
    });

    function ownerArgs(inputIndex: number, curPsbt: ExtPsbt) {
        return {
            userPubKeyPrefix: isP2TR(address) ? '' : pubKeyPrefix(pubkey),
            userXOnlyPubKey: PubKey(catToXOnly(pubkey, isP2TR(address))),
            userSig: curPsbt.getSig(inputIndex, { address }),
            contractInputIndexVal: -1n,
        };
    }

    function carrierTxWith(outputScript: string, value: bigint) {
        const carrier = new ExtPsbt({ network: 'pearl-testnet' as never });
        carrier.spendUTXO([getDummyUtxo(address)]);
        carrier.addOutput({ script: Buffer.from(outputScript, 'hex') as never, value });
        carrier.seal();
        return {
            hex: carrier.unsignedTx.toHex(),
            id: carrier.unsignedTx.getId(),
            outputIndex: 1,
        };
    }

    function forgeNftTx(localId: bigint, firstInput: UTXO) {
        const forging = new ExtPsbt({ network: 'pearl-testnet' as never });
        forging.spendUTXO([firstInput]);
        forging.addCovenantOutput(
            new CAT721Covenant(minterAddr, { ownerAddr: tokenReceiverAddr, localId }),
            Postage.NFT_POSTAGE,
        );
        forging.change(address, 1);
        forging.seal();
        return {
            hex: forging.unsignedTx.toHex(),
            utxo: {
                ...forging.getStatefulCovenantUtxo(1),
                state: { ownerAddr: tokenReceiverAddr, localId },
            } as CAT721Utxo,
            inputIndex: 0,
        };
    }

    async function buildHandMadeSpend(nftUtxo: CAT721Utxo, trace: Trace): Promise<ExtPsbt> {
        const nft = new CAT721Covenant(minterAddr, nftUtxo.state).bindToUtxo(nftUtxo);
        const { guard, outputNfts } = CAT721Covenant.createTransferGuard(
            [{ nft, inputIndex: 0 }],
            [{ address: tokenReceiverAddr, outputIndex: 1 }],
        );
        const guardPsbt = new ExtPsbt().spendUTXO(getDummyUtxo(address)).addCovenantOutput(guard, 1e8);
        const signedGuard = await testSigner.signPsbt(guardPsbt.seal().toHex(), guardPsbt.psbtOptions());
        guardPsbt.combine(Psbt.fromHex(signedGuard)).finalizeAllInputs();
        guard.bindToUtxo(guardPsbt.getStatefulCovenantUtxo(1));

        const outputNft = outputNfts[0]!;
        const psbt = new ExtPsbt()
            .addCovenantInput(nft)
            .addCovenantInput(guard)
            .addCovenantOutput(outputNft, Postage.NFT_POSTAGE)
            .change(address, 0);
        const witnesses: Witness[] = [];
        let nftContract: CAT721;
        let guardContract: CAT721Guard;
        const nftInvoke = (contract: CAT721, curPsbt: ExtPsbt): void => {
            contract.unlock(
                ownerArgs(0, curPsbt),
                guard.state,
                1n,
                getBackTraceInfo(trace.prevTxHex, trace.prevPrevTxHex, trace.prevTxInput),
            );
            nftContract = contract;
            witnesses[0] = contract.methodCallToWitness();
        };
        const guardInvoke = (contract: CAT721Guard, curPsbt: ExtPsbt): void => {
            const ownerAddrOrScripts = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(
                curPsbt.txOutputs.slice(1).map((output) => toByteString(uint8ArrayToHex(output.script))),
                ownerAddrOrScripts,
                0,
            );
            applyArray([outputNft.state.ownerAddr], ownerAddrOrScripts, 0);
            const localIds = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([outputNft.state.localId], localIds, 0);
            const scriptIndexes = fill(-1n, STATE_OUTPUT_COUNT_MAX);
            applyArray([0n], scriptIndexes, 0);
            const outputSatoshis = fill(toByteString(''), STATE_OUTPUT_COUNT_MAX);
            applyArray(getOutputSatoshisList(psbt).slice(1), outputSatoshis, 0);
            const states = fill<CAT721State, typeof TX_INPUT_COUNT_MAX>(
                { ownerAddr: '', localId: 0n },
                TX_INPUT_COUNT_MAX,
            );
            states[0] = nft.state;
            contract.unlock(
                ownerAddrOrScripts,
                localIds,
                scriptIndexes,
                outputSatoshis,
                states,
                BigInt(curPsbt.txOutputs.length - 1),
            );
            guardContract = contract;
            witnesses[1] = contract.methodCallToWitness();
        };
        psbt.updateCovenantInput(0, nft, { invokeMethod: nftInvoke });
        psbt.updateCovenantInput(1, guard, { invokeMethod: guardInvoke });
        const signed = await testSigner.signPsbt(psbt.seal().toHex(), psbt.psbtOptions());
        psbt.combine(Psbt.fromHex(signed));
        nftInvoke(nftContract!, psbt);
        guardInvoke(guardContract!, psbt);
        for (let i = 0; i <= 1; i += 1) {
            psbt.finalizeInput(i, () => ({ finalScriptWitness: witnessStackToScriptWitness(witnesses[i]) }));
        }
        return psbt;
    }

    it('control: an honest NFT verifies and pins the literal output state', async function () {
        this.timeout(120_000);
        const traced = honest.tracedUtxos[0];
        const utxo = { ...traced.nft.utxo!, state: { ownerAddr: tokenReceiverAddr, localId: 0n } } as CAT721Utxo;
        const spend = await buildHandMadeSpend(utxo, traced.trace);
        expectAllInputsVerify(spend);
        expect(uint8ArrayToHex(spend.txOutputs[0].script)).to.equal(uint8ArrayToHex(spend.stateHashRootScript));
        const expected = new CAT721Covenant(minterAddr, { ownerAddr: tokenReceiverAddr, localId: 0n });
        expect(uint8ArrayToHex(spend.txOutputs[1].script)).to.equal(expected.lockingScriptHex);
        expect(spend.getTxoStateHashes()[0]).to.equal(CAT721.stateHash({ ownerAddr: tokenReceiverAddr, localId: 0n }));
    });

    it('an NFT forged from a plain funding input is rejected by the VM', async function () {
        this.timeout(120_000);
        const carrier = carrierTxWith(addrToP2trLockingScript(address), 1000n);
        const forgingInput = {
            txId: carrier.id,
            outputIndex: carrier.outputIndex,
            satoshis: 1000,
            script: addrToP2trLockingScript(address),
        } as UTXO;
        const forged = forgeNftTx(7n, forgingInput);
        const spend = await buildHandMadeSpend(forged.utxo, {
            prevTxHex: forged.hex,
            prevPrevTxHex: carrier.hex,
            prevTxInput: forged.inputIndex,
        });
        expectInputRejectedByVm(spend, 0, 'SCRIPT_ERR_VERIFY');
    });

    it('an NFT forged with another collection minter is rejected by the VM', async function () {
        this.timeout(180_000);
        const other = await TestNFTGenerater.init({
            name: 't6-other',
            symbol: 'T6O',
            max: 100n,
            minterMd5: '',
            description: '',
        });
        const otherMinterScript = addrToP2trLockingScript(other.deployInfo.minterAddr);
        const carrier = carrierTxWith(otherMinterScript, 2000n);
        const forgingInput = {
            txId: carrier.id,
            outputIndex: carrier.outputIndex,
            satoshis: 2000,
            script: otherMinterScript,
        } as UTXO;
        const forged = forgeNftTx(8n, forgingInput);
        const spend = await buildHandMadeSpend(forged.utxo, {
            prevTxHex: forged.hex,
            prevPrevTxHex: carrier.hex,
            prevTxInput: forged.inputIndex,
        });
        expectInputRejectedByVm(spend, 0, 'SCRIPT_ERR_VERIFY');
    });
});
