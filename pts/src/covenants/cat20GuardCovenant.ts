import {
    ByteString,
    FixedArray,
    Int32,
    STATE_OUTPUT_COUNT_MAX,
    SupportedNetwork,
    StatefulCovenant,
    TX_INPUT_COUNT_MAX,
    GUARD_TOKEN_TYPE_MAX,
    fill,
} from '@scrypt-inc/scrypt-ts-btc';
import {
    CAT20Guard1TokenType,
    CAT20Guard2TokenTypes,
    CAT20GuardConstState,
    CAT20State,
} from '../contracts/index.js';
import { ContractUnlockArgs } from '../contracts/types.js';

export const CAT20_GUARD_ALIASES = ['guard1TokenType', 'guard2TokenTypes'] as const;
export type CAT20GuardAlias = (typeof CAT20_GUARD_ALIASES)[number];

const TOKEN_SCRIPT_PLACEHOLDERS = ['ff', 'fe'];
const ALIAS_CAPACITIES = [1, 2];

export class CAT20GuardCovenant extends StatefulCovenant<CAT20GuardConstState> {
    readonly selectedAlias: CAT20GuardAlias;

    constructor(state?: CAT20GuardConstState, network?: SupportedNetwork, alias?: CAT20GuardAlias) {
        // chain-side length precheck (spec r0.1 §4.2.5): plain JS Arrays can be
        // over-extended and on-chain loop bounds would silently ignore an
        // additional slot — a token-class-loss vector. Exact lengths, fail-closed here.
        if (state) {
            if (
                state.tokenScripts.length !== GUARD_TOKEN_TYPE_MAX ||
                state.tokenAmounts.length !== GUARD_TOKEN_TYPE_MAX ||
                state.tokenBurnAmounts.length !== GUARD_TOKEN_TYPE_MAX
            ) {
                throw new Error(
                    `CAT20GuardConstState token-type arrays must have exactly ${GUARD_TOKEN_TYPE_MAX} slots (got ${state.tokenScripts.length}/${state.tokenAmounts.length}/${state.tokenBurnAmounts.length})`,
                );
            }
            if (
                state.inputStateHashes.length !== TX_INPUT_COUNT_MAX ||
                state.tokenScriptIndexes.length !== TX_INPUT_COUNT_MAX
            ) {
                throw new Error(
                    `CAT20GuardConstState input arrays must have exactly ${TX_INPUT_COUNT_MAX} slots (got ${state.inputStateHashes.length}/${state.tokenScriptIndexes.length})`,
                );
            }
        }

        const tokenTypeCount = state
            ? state.tokenScripts.filter((script, index) => script !== TOKEN_SCRIPT_PLACEHOLDERS[index]).length
            : GUARD_TOKEN_TYPE_MAX;
        if (tokenTypeCount === 0) {
            throw new Error('CAT20Guard requires at least one token type');
        }
        // C6 rule (plan v0.8 §1): 1 token transfer -> guard1; 2 tokens, or ANY
        // burn -> guard2; more than 2 cannot be represented on the 2-slot state.
        const hasBurn = state
            ? state.tokenBurnAmounts.some((amount, index) => state.tokenScripts[index] !== TOKEN_SCRIPT_PLACEHOLDERS[index] && amount > 0n)
            : false;
        if (tokenTypeCount > GUARD_TOKEN_TYPE_MAX) {
            throw new Error(`CAT20Guard supports at most ${GUARD_TOKEN_TYPE_MAX} token types (got ${tokenTypeCount})`);
        }
        const selectedAlias = alias || CAT20_GUARD_ALIASES[tokenTypeCount === 1 && !hasBurn ? 0 : 1];
        const aliasIndex = CAT20_GUARD_ALIASES.indexOf(selectedAlias);
        if (aliasIndex === -1) {
            throw new Error(`Unknown CAT20Guard alias: ${selectedAlias}`);
        }
        if (tokenTypeCount > ALIAS_CAPACITIES[aliasIndex]) {
            throw new Error(`CAT20Guard alias ${selectedAlias} cannot hold ${tokenTypeCount} token types`);
        }

        super(
            state,
            [
                {
                    alias: 'guard1TokenType',
                    contract: new CAT20Guard1TokenType(),
                },
                {
                    alias: 'guard2TokenTypes',
                    contract: new CAT20Guard2TokenTypes(),
                },
            ],
            {
                network,
            },
        );
        this.selectedAlias = selectedAlias;
    }

    getSubContract(alias?: string) {
        return super.getSubContract(alias === undefined ? this.selectedAlias : alias);
    }

    // c5: replacement for the removed legacy CAT20Guard.createEmptyState (the
    // legacy class is no longer in the tree; its last copy is in git history).
    // 2-slot empty state: 'ff' occupies slot 0, 'fe' pins slot 1, so a fresh
    // state carries no token type until a real script is written into slot 0.
    static createEmptyState(deployerAddr: ByteString): CAT20GuardConstState {
        if (!deployerAddr) {
            throw new Error('deployerAddr is required');
        }
        const tokenScripts = fill('', GUARD_TOKEN_TYPE_MAX);
        tokenScripts[0] = TOKEN_SCRIPT_PLACEHOLDERS[0];
        tokenScripts[1] = TOKEN_SCRIPT_PLACEHOLDERS[1];
        return {
            tokenScripts,
            tokenAmounts: fill(0n, GUARD_TOKEN_TYPE_MAX),
            tokenBurnAmounts: fill(0n, GUARD_TOKEN_TYPE_MAX),
            inputStateHashes: fill('', TX_INPUT_COUNT_MAX),
            tokenScriptIndexes: fill(-1n, TX_INPUT_COUNT_MAX),
            deployerAddr,
        };
    }
}

export function unlockCAT20Guard(
    contract: CAT20Guard1TokenType | CAT20Guard2TokenTypes,
    ownerAddrOrScripts: FixedArray<ByteString, typeof STATE_OUTPUT_COUNT_MAX>,
    outputTokens: FixedArray<Int32, typeof STATE_OUTPUT_COUNT_MAX>,
    tokenScriptIndexes: FixedArray<Int32, typeof STATE_OUTPUT_COUNT_MAX>,
    outputSatoshis: FixedArray<ByteString, typeof STATE_OUTPUT_COUNT_MAX>,
    ftStates: FixedArray<CAT20State, typeof TX_INPUT_COUNT_MAX>,
    outputCount: Int32,
    deployerArgs?: ContractUnlockArgs,
): void {
    if (contract instanceof CAT20Guard1TokenType) {
        if (!deployerArgs) {
            throw new Error('guard1 deployer authorization is required');
        }
        contract.unlock(
            ownerAddrOrScripts,
            outputTokens,
            tokenScriptIndexes,
            outputSatoshis,
            ftStates,
            outputCount,
            deployerArgs,
        );
    } else {
        if (!deployerArgs) {
            throw new Error('guard2 deployer authorization is required');
        }
        contract.unlock(
            ownerAddrOrScripts,
            outputTokens,
            tokenScriptIndexes,
            outputSatoshis,
            ftStates,
            outputCount,
            deployerArgs,
        );
    }
}
