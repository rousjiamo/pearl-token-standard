import {
    assert,
    ByteString,
    FixedArray,
    GUARD_TOKEN_TYPE_MAX,
    Int32,
    len,
    method,
    Ripemd160,
    STATE_HASH_BYTE_LEN,
    StateLib,
    TX_INPUT_COUNT_MAX,
    TX_P2TR_OUTPUT_SCRIPT_BYTE_LEN,
} from '@scrypt-inc/scrypt-ts-btc';
import { CAT20GuardConstState } from './types.js';
import { OwnerUtils } from '../utils/ownerUtils.js';

export class CAT20GuardStateLib extends StateLib<CAT20GuardConstState> {
    @method()
    static recordsEmpty(_state: CAT20GuardConstState): boolean {
        let ok = true;
        for (let i = 0; i < TX_INPUT_COUNT_MAX; i++) {
            ok = ok && _state.tokenScriptIndexes[i] == -1n;
            ok = ok && len(_state.inputStateHashes[i]) == 0n;
        }
        for (let j = 0; j < GUARD_TOKEN_TYPE_MAX; j++) {
            ok = ok && _state.tokenAmounts[j] == 0n;
            ok = ok && _state.tokenBurnAmounts[j] == 0n;
        }
        return ok;
    }

    @method()
    static formalCheckState(_state: CAT20GuardConstState): Ripemd160 {
        CAT20GuardStateLib.checkTokenScriptsUniq(_state.tokenScripts);
        OwnerUtils.checkOwnerAddr(_state.deployerAddr);

        for (let i = 0; i < GUARD_TOKEN_TYPE_MAX; i++) {
            const scriptLen = len(_state.tokenScripts[i]);
            assert(scriptLen == 1n || scriptLen == TX_P2TR_OUTPUT_SCRIPT_BYTE_LEN);

            assert(_state.tokenAmounts[i] >= 0);
            assert(_state.tokenBurnAmounts[i] >= 0);
        }

        for (let i = 0; i < TX_INPUT_COUNT_MAX; i++) {
            const stateHashLen = len(_state.inputStateHashes[i]);
            assert(stateHashLen == 0n || stateHashLen == STATE_HASH_BYTE_LEN);

            const scriptIndex = _state.tokenScriptIndexes[i];
            assert(scriptIndex >= -1 && scriptIndex < GUARD_TOKEN_TYPE_MAX);
        }
        return CAT20GuardStateLib.stateHash(_state);
    }

    /**
     * Ensure tokenScripts does not have duplicate values
     * @param tokenScripts token scripts
     */
    @method()
    static checkTokenScriptsUniq(tokenScripts: FixedArray<ByteString, typeof GUARD_TOKEN_TYPE_MAX>): void {
        // c2: on the 2-slot state a single comparison is sufficient (plan v0.8 §1):
        // a duplicate script can only occupy both slots, and the per-slot length
        // asserts in the guards (34B or the 1-byte placeholder) close the
        // "shrink a script to 1 byte to dodge the compare" bypass (S3).
        assert(tokenScripts[0] != tokenScripts[1]);
    }
}
