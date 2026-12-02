#ifndef KVP_CNG_ECDSA_SIGN_H
#define KVP_CNG_ECDSA_SIGN_H
#include <windows.h>
#include <ncrypt.h>
#include <stddef.h>

typedef struct {
    NCRYPT_PROV_HANDLE provider;
    NCRYPT_KEY_HANDLE key;
} kvp_cng_machine_signer;

/* Opens an existing machine key only. This does not authorize or certify it. */
SECURITY_STATUS kvp_cng_open_machine_signer(const WCHAR *name, size_t name_length, kvp_cng_machine_signer *signer);
void kvp_cng_close_machine_signer(kvp_cng_machine_signer *signer);

/* Signs a SHA-256 digest using a caller-owned non-exportable CNG P-256 key.
 * This primitive neither opens nor exports the key, loads certificates, nor
 * establishes trust. The caller must bind the key to an authorized cert. */
SECURITY_STATUS kvp_cng_sign_p256_sha256(NCRYPT_KEY_HANDLE key,
    const BYTE *digest, DWORD digest_length, BYTE *signature,
    DWORD signature_capacity, DWORD *signature_length);

/* RFC 4754 raw r||s signature over SHA-256(message); caller owns all inputs. */
SECURITY_STATUS kvp_cng_sign_p256_message(NCRYPT_KEY_HANDLE key,
    const BYTE *message, DWORD message_length, BYTE *signature,
    DWORD signature_capacity, DWORD *signature_length);
#endif
