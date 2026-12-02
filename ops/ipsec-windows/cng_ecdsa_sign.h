#ifndef KVP_CNG_ECDSA_SIGN_H
#define KVP_CNG_ECDSA_SIGN_H
#include <windows.h>
#include <ncrypt.h>

/* Signs a SHA-256 digest using a caller-owned non-exportable CNG P-256 key.
 * This primitive neither opens nor exports the key, loads certificates, nor
 * establishes trust. The caller must bind the key to an authorized cert. */
SECURITY_STATUS kvp_cng_sign_p256_sha256(NCRYPT_KEY_HANDLE key,
    const BYTE *digest, DWORD digest_length, BYTE *signature,
    DWORD signature_capacity, DWORD *signature_length);
#endif
