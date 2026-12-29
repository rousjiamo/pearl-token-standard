import {
    assert,
    ByteString,
    sha256,
    Int32,
    len,
    method,
    OWNER_ADDR_CONTRACT_HASH_BYTE_LEN,
    prop,
    SmartContract,
} from '@scrypt-inc/scrypt-ts-btc';
import { BacktraceInfo } from '@scrypt-inc/scrypt-ts-btc';
import { ContractUnlockArgs } from '../types.js';
import { OwnerUtils } from '../utils/ownerUtils.js';
import { CAT721GuardStateLib } from './cat721GuardState.js';
import { CAT721StateLib } from './cat721State.js';
import { CAT721State, CAT721GuardConstState } from './types.js';

export class CAT721 extends SmartContract<CAT721State> {
    @prop()
    minterScript: ByteString;

    @prop()
    guardScript: ByteString;

    constructor(minterScript: ByteString, guardScript: ByteString) {
        super(...arguments);
        this.minterScript = minterScript;
        this.guardScript = guardScript;
    }

    @method()
    public unlock(
        unlockArgs: ContractUnlockArgs,
        // guard
        guardInfo: CAT721GuardConstState,
        guardInputIndex: Int32,
        // backtrace
        backtraceInfo: BacktraceInfo,
    ) {
        this.backtraceToScript(backtraceInfo, this.minterScript);

        CAT721StateLib.checkState(this.state);
        const nftStateHash = CAT721StateLib.stateHash(this.state);

        CAT721GuardStateLib.formalCheckState(guardInfo);
        const guardStateHash = CAT721GuardStateLib.stateHash(guardInfo);
        this.checkInputStateHash(guardInputIndex, guardStateHash);

        // make sure tx inputs contain a valid guard
        assert(this.ctx.spentScripts[Number(guardInputIndex)] == this.guardScript);
        this.checkGuardState(guardInfo, this.ctx.spentScript, nftStateHash, this.ctx.inputIndexVal);

        if (len(this.state.ownerAddr) == OWNER_ADDR_CONTRACT_HASH_BYTE_LEN) {
            // unlock token owned by contract script
            assert(unlockArgs.contractInputIndexVal >= 0n && unlockArgs.contractInputIndexVal < this.ctx.inputCount);
            // the owning contract is another input: never this token input, never the guard input
            assert(unlockArgs.contractInputIndexVal != this.ctx.inputIndexVal);
            assert(unlockArgs.contractInputIndexVal != guardInputIndex);
            assert(this.state.ownerAddr == sha256(this.ctx.spentScripts[Number(unlockArgs.contractInputIndexVal)]));
        } else {
            // unlock token owned by user key
            OwnerUtils.checkUserOwner(unlockArgs.userPubKeyPrefix, unlockArgs.userXOnlyPubKey, this.state.ownerAddr);
            assert(this.checkSig(unlockArgs.userSig, unlockArgs.userXOnlyPubKey));
        }
    }

    @method()
    checkGuardState(
        guardState: CAT721GuardConstState,
        // below params are all trustable
        nftScript: ByteString,
        nftStateHash: ByteString,
        nftInputIndexVal: Int32,
    ): void {
        // guard state contains current token state hash
        assert(guardState.inputStateHashes[Number(nftInputIndexVal)] == nftStateHash);

        // guard state contains current token script
        // and the corresponding value of array tokenScripts and tokenScriptIndexes is correct
        const nftScriptIndex = guardState.nftScriptIndexes[Number(nftInputIndexVal)];
        assert(guardState.nftScripts[Number(nftScriptIndex)] == nftScript);
    }
}
