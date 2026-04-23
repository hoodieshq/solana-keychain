/**
 * Fordefi signer configuration.
 *
 * Mirrors the Rust `FordefiSignerConfig` fields. The `privateKeyPem` string is
 * parsed once during signer construction and is not retained on the signer
 * instance; callers holding the PEM in a long-lived variable should discard it
 * after passing it here.
 */
export interface FordefiSignerConfig {
    /** Fordefi API User access token (Bearer credential). */
    accessToken: string;

    /**
     * API Signer private key in PEM form. Accepts PKCS#8
     * (`-----BEGIN PRIVATE KEY-----`) and SEC1 (`-----BEGIN EC PRIVATE KEY-----`)
     * encodings. Must be a P-256 key.
     */
    privateKeyPem: string;

    /** Fordefi vault identifier (UUID). */
    vaultId: string;

    /**
     * Target Fordefi chain. Supported: `"solana_mainnet"`, `"solana_devnet"`.
     * Defaults to `"solana_mainnet"`.
     */
    chain?: 'solana_mainnet' | 'solana_devnet';

    /** Custom API base URL. Defaults to `"https://api.fordefi.com"`. Must be HTTPS. */
    apiBaseUrl?: string;

    /** Polling cadence in milliseconds. Defaults to 2000. */
    pollIntervalMs?: number;

    /**
     * Overall polling deadline in milliseconds. Defaults to 300000 (5 min).
     * Raise for vaults with long approval policies.
     */
    pollTimeoutMs?: number;

    /**
     * Minimum delay between API calls in milliseconds, to spread requests
     * against Fordefi's rate limits. Defaults to 0 (no delay).
     */
    requestDelayMs?: number;
}
