#include "cng_ecdsa_sign.h"
#include <wchar.h>

SECURITY_STATUS kvp_cng_sign_p256_sha256(NCRYPT_KEY_HANDLE key,
    const BYTE *digest, DWORD digest_length, BYTE *signature,
    DWORD signature_capacity, DWORD *signature_length)
{
    SECURITY_STATUS status;
    DWORD size = 0, policy = 0, usage = 0, written = 0;
    WCHAR algorithm[32] = {0};
    if (signature_length) *signature_length = 0;
    if (!key || !digest || digest_length != 32 || !signature ||
        signature_capacity < 64 || !signature_length)
        return NTE_INVALID_PARAMETER;
    status = NCryptGetProperty(key, NCRYPT_ALGORITHM_PROPERTY, (PBYTE)algorithm,
                               sizeof(algorithm), &size, 0);
    if (status != ERROR_SUCCESS) return status;
    if (size < sizeof(WCHAR) || size > sizeof(algorithm) ||
        size % sizeof(WCHAR) != 0 || algorithm[size / sizeof(WCHAR) - 1] != L'\0' ||
        wcscmp(algorithm, NCRYPT_ECDSA_P256_ALGORITHM) != 0)
        return NTE_BAD_ALGID;
    status = NCryptGetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (PBYTE)&policy,
                               sizeof(policy), &size, 0);
    if (status != ERROR_SUCCESS) return status;
    if (size != sizeof(policy) || policy != 0) return NTE_PERM;
    status = NCryptGetProperty(key, NCRYPT_KEY_USAGE_PROPERTY, (PBYTE)&usage,
                               sizeof(usage), &size, 0);
    if (status != ERROR_SUCCESS) return status;
    if (size != sizeof(usage) || !(usage & NCRYPT_ALLOW_SIGNING_FLAG)) return NTE_PERM;
    status = NCryptSignHash(key, NULL, (PBYTE)digest, digest_length,
                            signature, signature_capacity, &written, 0);
    if (status != ERROR_SUCCESS) return status;
    if (written != 64) { SecureZeroMemory(signature, signature_capacity); return NTE_BAD_SIGNATURE; }
    *signature_length = written;
    return ERROR_SUCCESS;
}
