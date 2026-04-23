import type { Address } from '@solana/addresses';
import type {
    MessagePartialSigner,
    SignableMessage,
    SignatureDictionary,
    TransactionModifyingSigner,
} from '@solana/signers';
import type { Transaction, TransactionWithinSizeLimit, TransactionWithLifetime } from '@solana/transactions';

/**
 * Fordefi-backed Solana signer.
 *
 * Unlike the core `SolanaSigner` interface, `FordefiSolanaSigner` extends
 * {@link TransactionModifyingSigner} (not `TransactionPartialSigner`) because
 * Fordefi **guarantees** `recent_blockhash` replacement on every transaction
 * signing request. The returned transactions carry the refreshed blockhash and
 * the attached signature; the input transactions are never mutated.
 *
 * Callers must use the returned transactions for broadcast — the originals no
 * longer match the signatures after Fordefi's blockhash rewrite.
 *
 * Raw-message signing follows the standard `MessagePartialSigner` contract:
 * Fordefi does not mutate messages (no blockhash in a raw message), so the
 * returned `SignatureDictionary` verifies against the original bytes.
 *
 * @example
 * ```ts
 * const fordefi = await createFordefiSigner(config);
 * const [signedTx] = await fordefi.modifyAndSignTransactions([tx]);
 * // `signedTx` has the fresh blockhash + signature attached.
 * // Send `signedTx.messageBytes` + `signedTx.signatures` to the network.
 * ```
 */
export interface FordefiSolanaSigner<TAddress extends string = string>
    extends TransactionModifyingSigner<TAddress>,
        MessagePartialSigner<TAddress> {
    readonly address: Address<TAddress>;

    /**
     * Check whether the Fordefi API is reachable and the configured vault is accessible.
     */
    isAvailable(): Promise<boolean>;

    /**
     * Sign raw messages. Fordefi does not mutate messages — returned signatures
     * verify against the input bytes.
     */
    signMessages(messages: readonly SignableMessage[]): Promise<readonly SignatureDictionary[]>;

    /**
     * Sign transactions. Fordefi replaces `recent_blockhash` on every call and
     * may prepend `ComputeBudget` instructions when the input omits them.
     * Callers MUST use the returned transactions for broadcast; the input
     * transactions are untouched and no longer match the signatures.
     */
    modifyAndSignTransactions<T extends Transaction & TransactionWithinSizeLimit & TransactionWithLifetime>(
        transactions: readonly T[],
    ): Promise<readonly T[]>;
}
