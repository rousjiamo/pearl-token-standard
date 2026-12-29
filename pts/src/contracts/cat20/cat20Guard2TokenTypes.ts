import {
    assert,
    ByteString,
    FixedArray,
    Int32,
    len,
    method,
    OWNER_ADDR_CONTRACT_HASH_BYTE_LEN,
    Ripemd160,
    sha256,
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

export class CAT20Guard2TokenTypes extends SmartContract<CAT20GuardConstState> {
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
        // deployer authorization, as in guard1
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
        assert(this.state.inputStateHashes[Number(this.ctx.inputIndexVal)] == toByteString(''));
        const thisStateHash = CAT20GuardStateLib.formalCheckState(this.state);

        const inputTokenTypes: Int32 = this.state.tokenScripts[1] == toByteString('fe') ? 1n : 2n;
        assert(len(this.state.tokenScripts[0]) == TX_P2TR_OUTPUT_SCRIPT_BYTE_LEN);
        if (inputTokenTypes == 2n) {
            assert(len(this.state.tokenScripts[1]) == TX_P2TR_OUTPUT_SCRIPT_BYTE_LEN);
            assert(this.state.tokenScripts[0] != this.state.tokenScripts[1]);
        }
        // c4: on the 2-slot state there are no slots 2/3 left to pin

        let sumInputTokens0 = 0n;
        let sumInputTokens1 = 0n;
        let tokenScriptIndexMax = -1n;
        for (let i = 0n; i < TX_INPUT_COUNT_MAX; i++) {
            const tokenScriptIndex = this.state.tokenScriptIndexes[Number(i)];
            assert(tokenScriptIndex < inputTokenTypes);
            if (tokenScriptIndex != -1n) {
                const tokenScript = this.state.tokenScripts[Number(tokenScriptIndex)];
                assert(tokenScript == this.ctx.spentScripts[Number(i)]);
                CAT20StateLib.checkState(ftStates[Number(i)]);
                const ftStateHash = CAT20StateLib.stateHash(ftStates[Number(i)]);
                assert(this.state.inputStateHashes[Number(i)] == ftStateHash);
                if (tokenScriptIndex == 0n) {
                    sumInputTokens0 = SafeMath.add(sumInputTokens0, ftStates[Number(i)].amount);
                } else {
                    sumInputTokens1 = SafeMath.add(sumInputTokens1, ftStates[Number(i)].amount);
                }
                tokenScriptIndexMax = tokenScriptIndex > tokenScriptIndexMax ? tokenScriptIndex : tokenScriptIndexMax;
            }
            if (tokenScriptIndex != -1n || i == this.ctx.inputIndexVal) {
                this.checkInputStateHash(
                    i,
                    i !== this.ctx.inputIndexVal ? this.state.inputStateHashes[Number(i)] : thisStateHash,
                );
            }
        }
        assert(tokenScriptIndexMax >= 0n && tokenScriptIndexMax == inputTokenTypes - 1n);

        assert(outputCount >= 0n && outputCount <= STATE_OUTPUT_COUNT_MAX);
        let sumOutputTokens0 = 0n;
        let sumOutputTokens1 = 0n;
        for (let i = 0; i < STATE_OUTPUT_COUNT_MAX; i++) {
            if (i < outputCount) {
                const ownerAddrOrScript = ownerAddrOrScripts[i];
                assert(len(ownerAddrOrScript) > 0n);
                const tokenScriptIndex = tokenScriptIndexes[i];
                assert(tokenScriptIndex >= -1n && tokenScriptIndex < inputTokenTypes);
                if (tokenScriptIndex != -1n) {
                    // a token output: its owner is a valid owner encoding and it carries a non-zero value
                    OwnerUtils.checkOwnerAddr(ownerAddrOrScript);
                    assert(outputSatoshis[i] != TxUtils.ZERO_SATS);
                    const tokenAmount = outputTokens[i];
                    assert(tokenAmount > 0n);
                    if (tokenScriptIndex == 0n) {
                        sumOutputTokens0 = SafeMath.add(sumOutputTokens0, tokenAmount);
                    } else {
                        sumOutputTokens1 = SafeMath.add(sumOutputTokens1, tokenAmount);
                    }
                    const tokenStateHash = CAT20StateLib.stateHash({
                        ownerAddr: ownerAddrOrScript,
                        amount: tokenAmount,
                    });
                    assert(this.ctx.nextStateHashes[i] == tokenStateHash);
                    this.appendStateOutput(
                        TxUtils.buildOutput(this.state.tokenScripts[Number(tokenScriptIndex)], outputSatoshis[i]),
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

        assert(sumInputTokens0 == this.state.tokenAmounts[0]);
        assert(sumInputTokens1 == this.state.tokenAmounts[1]);
        assert(sumInputTokens0 == SafeMath.add(sumOutputTokens0, this.state.tokenBurnAmounts[0]));
        assert(sumInputTokens1 == SafeMath.add(sumOutputTokens1, this.state.tokenBurnAmounts[1]));
        assert(sumInputTokens0 > 0n);
        if (inputTokenTypes == 2n) {
            assert(sumInputTokens1 > 0n);
        } else {
            assert(sumInputTokens1 == 0n);
        }
        const outputs = this.buildStateOutputs();
        assert(this.checkOutputs(outputs), 'Outputs mismatch with the transaction context');
    }
}
