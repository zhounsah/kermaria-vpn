#include <windows.h>
#include <ncrypt.h>
#include <stdio.h>
#include <string.h>
#include "../../../ops/ipsec-windows/cng_ecdsa_sign.h"

/* LAB component probe only: ephemeral CNG keys; no key material is exported. */
int main(void)
{
    NCRYPT_PROV_HANDLE provider = 0;
    NCRYPT_KEY_HANDLE key = 0, other = 0, wrong_algorithm = 0, broad_usage = 0;
    DWORD policy = 0, usage = NCRYPT_ALLOW_SIGNING_FLAG, actual = ~0u;
    DWORD length = 0, signature_length = 0;
    BYTE digest[32] = { 0x4b, 0x56, 0x50, 0x2d, 0x4c, 0x41, 0x42 };
    BYTE signature[128];
    SECURITY_STATUS status;
    int result = 1;

#define CHECK(call) do { status = (call); if (status != ERROR_SUCCESS) { \
    fprintf(stderr, "CNG operation failed: 0x%08lx\n", (unsigned long)status); goto done; \
} } while (0)
    CHECK(NCryptOpenStorageProvider(&provider, MS_KEY_STORAGE_PROVIDER, 0));
    CHECK(NCryptCreatePersistedKey(provider, &key, NCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0));
    CHECK(NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (PBYTE)&policy, sizeof(policy), 0));
    CHECK(NCryptSetProperty(key, NCRYPT_KEY_USAGE_PROPERTY, (PBYTE)&usage, sizeof(usage), 0));
    CHECK(NCryptFinalizeKey(key, 0));
    CHECK(NCryptGetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, (PBYTE)&actual, sizeof(actual), &length, 0));
    if (length != sizeof(actual) || actual != 0) { fprintf(stderr, "Unexpected export policy\n"); goto done; }
    status = kvp_cng_sign_p256_sha256(key, digest, sizeof(digest) - 1, signature, sizeof(signature), &signature_length);
    if (status != NTE_INVALID_PARAMETER || signature_length != 0) { fprintf(stderr, "Invalid digest length not refused\n"); goto done; }
    CHECK(NCryptCreatePersistedKey(provider, &wrong_algorithm, NCRYPT_ECDSA_P384_ALGORITHM, NULL, 0, 0));
    CHECK(NCryptSetProperty(wrong_algorithm, NCRYPT_EXPORT_POLICY_PROPERTY, (PBYTE)&policy, sizeof(policy), 0));
    CHECK(NCryptFinalizeKey(wrong_algorithm, 0));
    status = kvp_cng_sign_p256_sha256(wrong_algorithm, digest, sizeof(digest), signature, sizeof(signature), &signature_length);
    if (status != NTE_BAD_ALGID || signature_length != 0) { fprintf(stderr, "Wrong algorithm not refused\n"); goto done; }
    CHECK(NCryptCreatePersistedKey(provider, &broad_usage, NCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0));
    CHECK(NCryptSetProperty(broad_usage, NCRYPT_EXPORT_POLICY_PROPERTY, (PBYTE)&policy, sizeof(policy), 0));
    CHECK(NCryptFinalizeKey(broad_usage, 0));
    status = kvp_cng_sign_p256_sha256(broad_usage, digest, sizeof(digest), signature, sizeof(signature), &signature_length);
    if (status != NTE_PERM || signature_length != 0) { fprintf(stderr, "Broad key usage not refused\n"); goto done; }
    CHECK(kvp_cng_sign_p256_sha256(key, digest, sizeof(digest), signature, sizeof(signature), &signature_length));
    if (signature_length != 64) { fprintf(stderr, "Unexpected P-256 signature size\n"); goto done; }
    CHECK(NCryptVerifySignature(key, NULL, digest, sizeof(digest), signature, signature_length, 0));
    digest[0] ^= 1;
    status = NCryptVerifySignature(key, NULL, digest, sizeof(digest), signature, signature_length, 0);
    if (status != NTE_BAD_SIGNATURE) {
        fprintf(stderr, "Unexpected altered digest result: 0x%08lx\n", (unsigned long)status); goto done;
    }
    digest[0] ^= 1;
    CHECK(NCryptCreatePersistedKey(provider, &other, NCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0));
    CHECK(NCryptSetProperty(other, NCRYPT_EXPORT_POLICY_PROPERTY, (PBYTE)&policy, sizeof(policy), 0));
    CHECK(NCryptSetProperty(other, NCRYPT_KEY_USAGE_PROPERTY, (PBYTE)&usage, sizeof(usage), 0));
    CHECK(NCryptFinalizeKey(other, 0));
    status = NCryptVerifySignature(other, NULL, digest, sizeof(digest), signature, signature_length, 0);
    if (status != NTE_BAD_SIGNATURE) {
        fprintf(stderr, "Unexpected wrong key result: 0x%08lx\n", (unsigned long)status); goto done;
    }
    {
        const BYTE message[] = "Kermaria CNG bridge fixture";
        BYTE expected_digest[32] = {0xf8,0x64,0x29,0x60,0x0b,0xce,0x2f,0xe9,
            0x1f,0xc9,0xb3,0x89,0x27,0xd4,0xf1,0xab,0x9a,0x1c,0xfb,0x69,
            0xec,0x2a,0x5a,0x20,0x33,0xd1,0xb0,0x34,0x9b,0xd3,0xb0,0xde};
        CHECK(kvp_cng_sign_p256_message(key, message, sizeof(message) - 1,
                                        signature, sizeof(signature), &signature_length));
        CHECK(NCryptVerifySignature(key, NULL, expected_digest, sizeof(expected_digest), signature, signature_length, 0));
        expected_digest[0] ^= 1;
        status = NCryptVerifySignature(key, NULL, expected_digest, sizeof(expected_digest), signature, signature_length, 0);
        if (status != NTE_BAD_SIGNATURE) { fprintf(stderr, "Altered message digest not refused\n"); goto done; }
    }
    puts("PASS: native CNG adapter P-256 ephemeral key, digest and message signatures, six refusals.");
    puts("SCOPE: local component only; no strongSwan, revocation, IKE SA or traffic tested.");
    result = 0;
done:
    SecureZeroMemory(signature, sizeof(signature));
    if (broad_usage) NCryptFreeObject(broad_usage);
    if (wrong_algorithm) NCryptFreeObject(wrong_algorithm);
    if (other) NCryptFreeObject(other);
    if (key) NCryptFreeObject(key);
    if (provider) NCryptFreeObject(provider);
    return result;
}
