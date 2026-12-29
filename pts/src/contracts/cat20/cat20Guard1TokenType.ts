import {
    assert,
    ByteString,
    FixedArray,
    sha256,
    Int32,
    len,
    method,
    OWNER_ADDR_CONTRACT_HASH_BYTE_LEN,
    Ripemd160,
    SmartContract,
    STATE_OUTPUT_COUNT_MAX,
    toByteString,
    TX_INPUT_COUNT_MAX,
    TX_P2TR_OUTPUT_SCRIPT_BYTE_LEN,
    TxUtils,
} from '@scrypt-inc/scrypt-ts-btc';
import { CAT20GuardConstState, CAT20State } from './types.js';
import { ContractUnlockArgs } from '../types.js';
import { OwnerUtils } from '../utils/ownerUtils.js';
import { SafeMath } from '../utils/safeMath.js';
import { CAT20StateLib } from './cat20State.js';
import { CAT20GuardStateLib } from './cat20GuardState.js';

export class CAT20Guard1TokenType extends SmartContract<CAT20GuardConstState> {
    @method({ autoCheckInputStateHash: false })
    public unlock(
        ownerAddrOrScripts: FixedArray<ByteString, typeof STATE_OUTPUT_COUNT_MAX>,
        outputTokens: FixedArray<Int32, typeof STATE_OUTPUT_COUNT_MAX>,
        tokenScriptIndexes: FixedArray<Int32, typeof STATE_OUTPUT_COUNT_MAX>,
        outputSatoshis: FixedArray<ByteString, typeof STATE_OUTPUT_COUNT_MAX>,
        ftStates: FixedArray<CAT20State, typeof TX_INPUT_COUNT_MAX>,
        outputCount: Int32,
        deployerArgs: ContractUnlockArgs,
    ) {
        if (len(this.state.deployerAddr) == OWNER_ADDR_CONTRACT_HASH_BYTE_LEN) {
            assert(deployerArgs.contractInputIndexVal >= 0n && deployerArgs.contractInputIndexVal < this.ctx.inputCount);
            assert(
                this.state.deployerAddr ==
                    sha256(this.ctx.spentScripts[Number(deployerArgs.contractInputIndexVal)]),
            );
        } else {
            OwnerUtils.checkUserOwner(
                deployerArgs.userPubKeyPrefix,
                deployerArgs.userXOnlyPubKey,
                this.state.deployerAddr,
            );
            assert(this.checkSig(deployerArgs.userSig, deployerArgs.userXOnlyPubKey));
        }
        assert(CAT20GuardStateLib.recordsEmpty(this.state));
        assert(this.state.inputStateHashes[Number(this.ctx.inputIndexVal)] == toByteString(''));
        const thisStateHash = CAT20GuardStateLib.formalCheckState(this.state);

        assert(len(this.state.tokenScripts[0]) == TX_P2TR_OUTPUT_SCRIPT_BYTE_LEN);
        // c3: on the 2-slot state only the 'fe' placeholder slot remains to pin
        assert(this.state.tokenScripts[1] == toByteString('fe'));
        assert(this.state.tokenAmounts[1] == 0n && this.state.tokenBurnAmounts[1] == 0n);

        assert(this.state.tokenScripts[0] != this.ctx.spentScripts[Number(this.ctx.inputIndexVal)]);
        let sumInputTokens = 0n;
        let hasTokenInput = false;
        for (let i = 0n; i < TX_INPUT_COUNT_MAX; i++) {
            const isToken = this.state.tokenScripts[0] == this.ctx.spentScripts[Number(i)];
            if (isToken) {
                CAT20StateLib.checkState(ftStates[Number(i)]);
                sumInputTokens = SafeMath.add(sumInputTokens, ftStates[Number(i)].amount);
                hasTokenInput = true;
            }
            if (isToken || i == this.ctx.inputIndexVal) {
                this.checkInputStateHash(i, isToken ? CAT20StateLib.stateHash(ftStates[Number(i)]) : thisStateHash);
            }
        }
        assert(hasTokenInput);

        assert(outputCount >= 0n && outputCount <= STATE_OUTPUT_COUNT_MAX);
        let sumOutputTokens = 0n;
        for (let i = 0; i < STATE_OUTPUT_COUNT_MAX; i++) {
            if (i < outputCount) {
                const ownerAddrOrScript = ownerAddrOrScripts[i];
                assert(len(ownerAddrOrScript) > 0n);
                const tokenScriptIndex = tokenScriptIndexes[i];
                assert(tokenScriptIndex >= -1n && tokenScriptIndex <= 0n);
                if (tokenScriptIndex != -1n) {
                    // a token output: its owner is a valid owner encoding and it carries a non-zero value
                    OwnerUtils.checkOwnerAddr(ownerAddrOrScript);
                    assert(outputSatoshis[i] != TxUtils.ZERO_SATS);
                    const tokenAmount = outputTokens[i];
                    assert(tokenAmount > 0n);
                    sumOutputTokens = SafeMath.add(sumOutputTokens, tokenAmount);
                    const tokenStateHash = CAT20StateLib.stateHash({
                        ownerAddr: ownerAddrOrScript,
                        amount: tokenAmount,
                    });
                    assert(this.ctx.nextStateHashes[i] == tokenStateHash);
                    this.appendStateOutput(
                        TxUtils.buildOutput(this.state.tokenScripts[0], outputSatoshis[i]),
                        Ripemd160(tokenStateHash),
                    );
                } else {
                    assert(outputTokens[i] == 0n);
                    assert(ownerAddrOrScript != this.state.tokenScripts[0]);
                    assert(ownerAddrOrScript != this.state.tokenScripts[1]);
                    this.appendStateOutput(
                        TxUtils.buildOutput(ownerAddrOrScript, outputSatoshis[i]),
                        this.ctx.nextStateHashes[i] as Ripemd160,
                    );
                }
            } else {
                assert(len(ownerAddrOrScripts[i]) == 0n);
                assert(tokenScriptIndexes[i] == -1n);
                assert(outputTokens[i] == 0n);
                assert(this.ctx.nextStateHashes[i] == toByteString(''));
                assert(outputSatoshis[i] == toByteString(''));
            }
        }

        assert(sumInputTokens == sumOutputTokens);
        assert(this.state.tokenBurnAmounts[0] == 0n);
        assert(sumInputTokens > 0n);
        const outputs = this.buildStateOutputs();
        assert(this.checkOutputs(outputs), 'Outputs mismatch with the transaction context');
    }
}
