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
    TX_INPUT_COUNT_MAX,
} from '@scrypt-inc/scrypt-ts-btc';
import { ContractUnlockArgs } from '../types.js';
import { OwnerUtils } from '../utils/ownerUtils.js';
import { CAT20GuardConstState, CAT20State } from './types.js';
import { CAT20StateLib } from './cat20State.js';
import { CAT20GuardStateLib } from './cat20GuardState.js';
import { BacktraceInfo } from '@scrypt-inc/scrypt-ts-btc';

export class CAT20 extends SmartContract<CAT20State> {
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
        guardState: CAT20GuardConstState,
        guardInputIndex: Int32,
        // backtrace
        backtraceInfo: BacktraceInfo,
    ) {
        this.backtraceToScript(backtraceInfo, this.minterScript);

        CAT20StateLib.checkState(this.state);
        const ftStateHash = CAT20StateLib.stateHash(this.state);

        // Both guard leaves validate and hash this same state on their own path.
        const guardStateHash = CAT20GuardStateLib.stateHash(guardState);
        this.checkInputStateHash(guardInputIndex, guardStateHash);

        // make sure tx inputs contain a valid guard
        assert(this.ctx.spentScripts[Number(guardInputIndex)] == this.guardScript);
        let guardCount = 0n;
        for (let i = 0; i < TX_INPUT_COUNT_MAX; i++) {
            if (this.ctx.spentScripts[i] == this.guardScript) {
                guardCount++;
            }
        }
        assert(guardCount == 1n);
        this.checkGuardState(guardState, this.ctx.spentScript, ftStateHash, this.ctx.inputIndexVal);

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
        guardState: CAT20GuardConstState,
        // below params are all trustable
        ftScript: ByteString,
        ftStateHash: ByteString,
        ftInputIndexVal: Int32,
    ): void {
        if (CAT20GuardStateLib.recordsEmpty(guardState)) {
            assert(guardState.tokenScripts[0] == ftScript);
        } else {
            // guard state contains current token state hash
            assert(guardState.inputStateHashes[Number(ftInputIndexVal)] == ftStateHash);

            // guard state contains current token script
            // and the corresponding value of array tokenScripts and tokenScriptIndexes is correct
            const tokenScriptIndex = guardState.tokenScriptIndexes[Number(ftInputIndexVal)];
            assert(tokenScriptIndex >= 0n, 'tokenScriptIndex must be non-negative');
            assert(guardState.tokenScripts[Number(tokenScriptIndex)] == ftScript);
        }
    }
}
