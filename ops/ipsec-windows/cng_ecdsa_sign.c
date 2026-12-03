#include "cng_ecdsa_sign.h"
#include <bcrypt.h>
#include <wchar.h>

static SECURITY_STATUS validate_key(NCRYPT_KEY_HANDLE key)
{
    SECURITY_STATUS status;
    DWORD size = 0, policy = 0, usage = 0;
    WCHAR algorithm[32] = {0};
    if (!key) return NTE_INVALID_PARAMETER;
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
    if (size != sizeof(usage) || usage != NCRYPT_ALLOW_SIGNING_FLAG) return NTE_PERM;
    return ERROR_SUCCESS;
}

void kvp_cng_close_machine_signer(kvp_cng_machine_signer *signer)
{
    if (!signer) return;
    if (signer->key) NCryptFreeObject(signer->key);
    if (signer->provider) NCryptFreeObject(signer->provider);
    signer->key = 0;
    signer->provider = 0;
}

SECURITY_STATUS kvp_cng_open_machine_signer(const WCHAR *name, size_t name_length, kvp_cng_machine_signer *signer)
{
    SECURITY_STATUS status;
    size_t i;
    WCHAR bounded_name[129] = {0};
    if (!signer || signer->key || signer->provider) return NTE_INVALID_PARAMETER;
    if (!name || name_length == 0 || name_length > 128) return NTE_INVALID_PARAMETER;
    for (i = 0; i < name_length; ++i)
    {
        if (!((name[i] >= L'a' && name[i] <= L'z') || (name[i] >= L'A' && name[i] <= L'Z') ||
              (name[i] >= L'0' && name[i] <= L'9') || name[i] == L'-' || name[i] == L'_' || name[i] == L'.'))
            return NTE_INVALID_PARAMETER;
        bounded_name[i] = name[i];
    }
    status = NCryptOpenStorageProvider(&signer->provider, MS_KEY_STORAGE_PROVIDER, 0);
    if (status != ERROR_SUCCESS) goto fail;
    status = NCryptOpenKey(signer->provider, &signer->key, bounded_name, 0, NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    if (status != ERROR_SUCCESS) goto fail;
    status = validate_key(signer->key);
    if (status != ERROR_SUCCESS) goto fail;
    return ERROR_SUCCESS;
fail:
    kvp_cng_close_machine_signer(signer);
    return status;
}

SECURITY_STATUS kvp_cng_sign_p256_sha256(NCRYPT_KEY_HANDLE key,
    const BYTE *digest, DWORD digest_length, BYTE *signature,
    DWORD signature_capacity, DWORD *signature_length)
{
    SECURITY_STATUS status;
    DWORD written = 0;
    if (signature_length) *signature_length = 0;
    if (!key || !digest || digest_length != 32 || !signature ||
        signature_capacity < 64 || !signature_length)
        return NTE_INVALID_PARAMETER;
    status = validate_key(key);
    if (status != ERROR_SUCCESS) return status;
    status = NCryptSignHash(key, NULL, (PBYTE)digest, digest_length,
                            signature, signature_capacity, &written, 0);
    if (status != ERROR_SUCCESS) return status;
    if (written != 64) { SecureZeroMemory(signature, signature_capacity); return NTE_BAD_SIGNATURE; }
    *signature_length = written;
    return ERROR_SUCCESS;
}

SECURITY_STATUS kvp_cng_sign_p256_message(NCRYPT_KEY_HANDLE key,
    const BYTE *message, DWORD message_length, BYTE *signature,
    DWORD signature_capacity, DWORD *signature_length)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    BYTE digest[32] = {0};
    NTSTATUS hash_status;
    SECURITY_STATUS result = NTE_INTERNAL_ERROR;
    if (signature_length) *signature_length = 0;
    if (!key || !message || message_length > 1048576 || !signature ||
        signature_capacity < 64 || !signature_length)
        return NTE_INVALID_PARAMETER;
    hash_status = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (hash_status < 0) goto done;
    hash_status = BCryptCreateHash(algorithm, &hash, NULL, 0, NULL, 0, 0);
    if (hash_status < 0) goto done;
    hash_status = BCryptHashData(hash, (PUCHAR)message, message_length, 0);
    if (hash_status < 0) goto done;
    hash_status = BCryptFinishHash(hash, digest, sizeof(digest), 0);
    if (hash_status < 0) goto done;
    result = kvp_cng_sign_p256_sha256(key, digest, sizeof(digest), signature,
                                      signature_capacity, signature_length);
done:
    SecureZeroMemory(digest, sizeof(digest));
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    return result;
}
