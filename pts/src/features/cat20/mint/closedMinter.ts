import { Psbt, Transaction } from '@scrypt-inc/bitcoinjs-lib';
import { ChainProvider, ExtPsbt, Int32, markSpent, Ripemd160, Signer, UTXO, UtxoProvider } from '@scrypt-inc/scrypt-ts-btc';
import { ClosedMinterCat20Meta, CAT20ClosedMinterUtxo, getTxId, toTokenAddress, CAT20Utxo } from '../../../lib/index.js';
import { CAT20ClosedMinterCovenant } from '../../../covenants/index.js';
/**
 * Mint CAT20 tokens in a single transaction.
 * @param signer a signer, such as {@link DefaultSigner} or {@link UnisatSigner}
 * @param utxoProvider a  {@link UtxoProvider}
 * @param chainProvider a  {@link ChainProvider}
 * @param minterUtxo an UTXO that contains the minter of the CAT20 token
 * @param tokenId the id of the CAT20 token
 * @param metadata the metadata of the CAT20 token
 * @param tokenReceiver the recipient's address of the newly minted tokens
 * @param changeAddress the address to receive change satoshis, use the signer address as the default
 * @param feeRate the fee rate for constructing transactions
 * @returns the mint transaction
 */
/**
 * Build the unsigned mint transaction without signing or broadcasting, so a
 * caller can chain it with other transactions under one signature and only
 * broadcast after every local check passes. By default the minter's spent and
 * parent transactions are fetched from the chain provider; pass local hexes to
 * chain off unconfirmed transactions.
 */
export async function constructClosedMint(
    chainProvider: ChainProvider,
    address: string,
    pubkey: string,
    minterUtxo: CAT20ClosedMinterUtxo,
    tokenId: string,
    metadata: ClosedMinterCat20Meta,
    amount: Int32,
    feeRate: number,
    utxos: UTXO[],
    localTxs?: {
        spentMinterTxHex?: string;
        minterPreTxHex?: string;
    },
    destroyMinter = false,
): Promise<{
    mintPsbt: ExtPsbt;
    receiver: Ripemd160;
    tokenOutputIndex: number;
}> {
    const minterInputIndex = 0;
    const spentMinterTxHex =
        localTxs?.spentMinterTxHex || (await chainProvider.getRawTransaction(minterUtxo.txId));
    const spentMinterTx = Transaction.fromHex(spentMinterTxHex);
    const minterPreTxHex =
        localTxs?.minterPreTxHex ||
        (await chainProvider.getRawTransaction(getTxId(spentMinterTx.ins[minterInputIndex])));

    const minterCovenant = new CAT20ClosedMinterCovenant(tokenId, address, metadata, minterUtxo.state).bindToUtxo(
        minterUtxo,
    );

    const receiver = Ripemd160(toTokenAddress(address));
    const mintPsbt = CAT20ClosedMinterCovenant.buildMintTx(
        minterPreTxHex,
        spentMinterTxHex,
        minterCovenant,
        receiver,
        address,
        pubkey,
        amount,
        utxos,
        feeRate,
        address,
        destroyMinter,
    );
    // outputs: state root, next minter (absent when destroyed), token
    return { mintPsbt, receiver, tokenOutputIndex: destroyMinter ? 1 : 2 };
}

export async function closedMint(
    signer: Signer,
    utxoProvider: UtxoProvider,
    chainProvider: ChainProvider,
    minterUtxo: CAT20ClosedMinterUtxo,
    tokenId: string,
    metadata: ClosedMinterCat20Meta,
    amount: Int32,
    feeRate: number,
    destroyMinter = false,
): Promise<{
    ftUtxo: CAT20Utxo;
    mintTx: ExtPsbt;
    mintTxId: string;
}> {
    const address = await signer.getAddress();
    const pubkey = await signer.getPublicKey();

    const utxos = await utxoProvider.getUtxos(address);

    const { mintPsbt, receiver, tokenOutputIndex } = await constructClosedMint(
        chainProvider,
        address,
        pubkey,
        minterUtxo,
        tokenId,
        metadata,
        amount,
        feeRate,
        utxos,
        undefined,
        destroyMinter,
    );

    const signedMintPsbt = await signer.signPsbt(mintPsbt.toHex(), mintPsbt.psbtOptions());

    await mintPsbt.combine(Psbt.fromHex(signedMintPsbt)).finalizeAllInputs();

    const mintTx = mintPsbt.extractTransaction();

    await chainProvider.broadcast(mintTx.toHex());
    markSpent(utxoProvider, mintTx);


    const ftUtxo: CAT20Utxo = {
        ...mintPsbt.getStatefulCovenantUtxo(tokenOutputIndex),
        state: {
            ownerAddr: receiver,
            amount: amount,
        },
    };
    return {
        ftUtxo,
        mintTxId: mintTx.getId(),
        mintTx: mintPsbt,
    };
}
