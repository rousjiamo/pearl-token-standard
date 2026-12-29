import { Psbt } from '@scrypt-inc/bitcoinjs-lib';
import { ChainProvider, ExtPsbt, markSpent, Signer, UTXO, UtxoProvider } from '@scrypt-inc/scrypt-ts-btc';
import { CAT20ClosedMinterCovenant } from '../../../covenants/index.js';
import { Postage, Cat20TokenInfo, ClosedMinterCat20Meta, dummySig, getDummyUtxo } from '../../../lib/index.js';

/**
 * Build the unsigned commit and reveal transactions without signing or
 * broadcasting, so a caller can chain them with later transactions under one
 * signature and broadcast nothing until every local check passes.
 */
export async function constructDeployClosedMinter(
    address: string,
    pubKey: string,
    utxos: UTXO[],
    metadata: ClosedMinterCat20Meta,
    feeRate: number,
    changeAddress?: string,
): Promise<{
    tokenId: string;
    tokenAddr: string;
    minterAddr: string;
    commitPsbt: ExtPsbt;
    revealPsbt: ExtPsbt;
    sigRequests: Parameters<Signer['signPsbts']>[0];
}> {
    changeAddress = changeAddress || address;

    const { revealTxVSize } = estimateDeployTxVSizes(metadata, address, pubKey, changeAddress, feeRate);

    const commitTxOutputsAmount = revealTxVSize * feeRate + Postage.MINTER_POSTAGE;

    const { tokenId, tokenAddr, minterAddr, commitPsbt, revealPsbt } = buildCommitAndRevealTxs(
        metadata,
        utxos,
        address,
        pubKey,
        changeAddress,
        feeRate,
        commitTxOutputsAmount,
    );

    const sigRequests = [
        {
            psbtHex: commitPsbt.toHex(),
            options: {
                autoFinalized: false,
                toSignInputs: utxos.map((_, index) => {
                    return { index: index, address: changeAddress };
                }),
            },
        },
        {
            psbtHex: revealPsbt.toHex(),
            options: revealPsbt.psbtOptions(),
        },
    ];
    return { tokenId, tokenAddr, minterAddr, commitPsbt, revealPsbt, sigRequests };
}

/**
 * Deploy a CAT20 token with ClosedMinter: construct (constructDeployClosedMinter),
 * sign, and broadcast the commit and reveal transactions.
 */
export async function deployClosedMinter(
    signer: Signer,
    utxoProvider: UtxoProvider,
    chainProvider: ChainProvider,
    metadata: ClosedMinterCat20Meta,
    feeRate: number,
    changeAddress?: string,
): Promise<
    Cat20TokenInfo<ClosedMinterCat20Meta> & {
        genesisTx: ExtPsbt;
        revealTx: ExtPsbt;
    }
> {
    const pubKey = await signer.getPublicKey();
    const address = await signer.getAddress();
    const utxos = await utxoProvider.getUtxos(address);

    const { tokenId, tokenAddr, minterAddr, commitPsbt, revealPsbt, sigRequests } =
        await constructDeployClosedMinter(address, pubKey, utxos, metadata, feeRate, changeAddress);

    // sign the psbts
    const [signedCommitPsbt, signedRevealPsbt] = await signer.signPsbts(sigRequests);

    // combine and finalize the signed psbts
    const genesisTxPsbt = commitPsbt.combine(Psbt.fromHex(signedCommitPsbt)).finalizeAllInputs();
    const revealTxPsbt = revealPsbt.combine(Psbt.fromHex(signedRevealPsbt)).finalizeAllInputs();

    // broadcast the psbts
    const genesisTx = genesisTxPsbt.extractTransaction();
    const revealTx = revealTxPsbt.extractTransaction();
    await chainProvider.broadcast(genesisTx.toHex());
    markSpent(utxoProvider, genesisTx);
    await chainProvider.broadcast(revealTx.toHex());
    markSpent(utxoProvider, revealTx);

    return {
        tokenId,
        tokenAddr,
        minterAddr,
        genesisTxid: genesisTx.getId(),
        revealTxid: revealTx.getId(),
        metadata,
        genesisTx: genesisTxPsbt,
        revealTx: revealTxPsbt,
        timestamp: new Date().getTime(),
    };
}

function estimateDeployTxVSizes(
    metadata: ClosedMinterCat20Meta,
    address: string,
    pubKey: string,
    changeAddress: string,
    feeRate: number,
): {
    commitTxVSize: number;
    revealTxVSize: number;
} {
    const { commitPsbt: dummyCommitPsbt, revealPsbt: dummyRevealPsbt } = buildCommitAndRevealTxs(
        metadata,
        [getDummyUtxo(changeAddress)],
        address,
        pubKey,
        changeAddress,
        feeRate,
        Postage.METADATA_POSTAGE,
    );

    dummySig(dummyCommitPsbt, changeAddress);

    return {
        commitTxVSize: dummyCommitPsbt.extractTransaction().virtualSize(),
        revealTxVSize: dummyRevealPsbt.estimateVSize(),
    };
}

function buildCommitAndRevealTxs(
    metadata: ClosedMinterCat20Meta,
    utxos: UTXO[],
    address: string,
    pubKey: string,
    changeAddress: string,
    feeRate: number,
    commitTxOutputsAmount: number,
) {
    // build the commit tx
    const commitPsbt = CAT20ClosedMinterCovenant.buildCommitTx(
        metadata,
        address,
        pubKey,
        utxos,
        commitTxOutputsAmount,
        changeAddress,
        feeRate,
    );

    // build the reveal tx
    const { tokenId, tokenAddr, minterAddr, revealPsbt } = CAT20ClosedMinterCovenant.buildRevealTx(
        commitPsbt.getUtxo(0),
        metadata,
        address,
        pubKey,
        [commitPsbt.getUtxo(1)],
    );

    return {
        tokenId,
        tokenAddr,
        minterAddr,
        commitPsbt,
        revealPsbt,
        newFeeUtxo: commitPsbt.getUtxo(2),
    };
}