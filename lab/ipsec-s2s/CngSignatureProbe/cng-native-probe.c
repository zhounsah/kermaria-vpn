#include <windows.h>
#include <ncrypt.h>
#include <stdio.h>
#include <string.h>

/* LAB component probe only: ephemeral CNG keys; no key material is exported. */
int main(void)
{
    NCRYPT_PROV_HANDLE provider = 0;
    NCRYPT_KEY_HANDLE key = 0, other = 0;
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
    CHECK(NCryptSignHash(key, NULL, digest, sizeof(digest), signature, sizeof(signature), &signature_length, 0));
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
    puts("PASS: native NCrypt P-256 ephemeral key, export policy zero, signature and two refusals.");
    puts("SCOPE: local component only; no strongSwan, revocation, IKE SA or traffic tested.");
    result = 0;
done:
    SecureZeroMemory(signature, sizeof(signature));
    if (other) NCryptFreeObject(other);
    if (key) NCryptFreeObject(key);
    if (provider) NCryptFreeObject(provider);
    return result;
}
