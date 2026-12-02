#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <stdio.h>
#include <wchar.h>
#include "../../../ops/ipsec-windows/cng_ecdsa_sign.h"

/* A uniquely named machine fixture is removed only through its own handle. */
int main(void)
{
    NCRYPT_PROV_HANDLE provider = 0;
    NCRYPT_KEY_HANDLE created = 0;
    kvp_cng_machine_signer opened = {0};
    BYTE random[16], signature[128];
    const BYTE message[] = "Kermaria CNG bridge fixture";
    BYTE expected_digest[32] = {0xf8,0x64,0x29,0x60,0x0b,0xce,0x2f,0xe9,
        0x1f,0xc9,0xb3,0x89,0x27,0xd4,0xf1,0xab,0x9a,0x1c,0xfb,0x69,
        0xec,0x2a,0x5a,0x20,0x33,0xd1,0xb0,0x34,0x9b,0xd3,0xb0,0xde};
    WCHAR name[64] = L"KVP-LAB-CNG-";
    const WCHAR hex[] = L"0123456789abcdef";
    DWORD policy = 0, usage = NCRYPT_ALLOW_SIGNING_FLAG, length = 0;
    SECURITY_STATUS status = NTE_INTERNAL_ERROR;
    int result = 1;
    size_t i, prefix = wcslen(name);
#define CHECK(call) do { status = (call); if (status != ERROR_SUCCESS) { \
    fprintf(stderr, "CNG machine fixture failed: 0x%08lx\n", (unsigned long)status); goto done; \
} } while (0)
    if (BCryptGenRandom(NULL, random, sizeof(random), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) goto done;
    for (i = 0; i < sizeof(random); ++i) { name[prefix + i*2] = hex[random[i] >> 4]; name[prefix + i*2+1] = hex[random[i] & 15]; }
    name[prefix + sizeof(random)*2] = L'\0';
    CHECK(NCryptOpenStorageProvider(&provider, MS_KEY_STORAGE_PROVIDER, 0));
    CHECK(NCryptCreatePersistedKey(provider, &created, NCRYPT_ECDSA_P256_ALGORITHM, name, 0, NCRYPT_MACHINE_KEY_FLAG));
    CHECK(NCryptSetProperty(created, NCRYPT_EXPORT_POLICY_PROPERTY, (PBYTE)&policy, sizeof(policy), 0));
    CHECK(NCryptSetProperty(created, NCRYPT_KEY_USAGE_PROPERTY, (PBYTE)&usage, sizeof(usage), 0));
    CHECK(NCryptFinalizeKey(created, 0));
    status = kvp_cng_open_machine_signer(L"invalid/name", 12, &opened);
    if (status != NTE_INVALID_PARAMETER || opened.key || opened.provider) { fprintf(stderr, "Invalid name not refused\n"); goto done; }
    CHECK(kvp_cng_open_machine_signer(name, wcslen(name), &opened));
    {
        NCRYPT_KEY_HANDLE retained_key = opened.key;
        NCRYPT_PROV_HANDLE retained_provider = opened.provider;
        status = kvp_cng_open_machine_signer(name, wcslen(name), &opened);
        if (status != NTE_INVALID_PARAMETER || opened.key != retained_key || opened.provider != retained_provider) {
            fprintf(stderr, "Already-open handle not preserved\n"); goto done;
        }
    }
    CHECK(kvp_cng_sign_p256_message(opened.key, message, sizeof(message)-1, signature, sizeof(signature), &length));
    CHECK(NCryptVerifySignature(created, NULL, expected_digest, sizeof(expected_digest), signature, length, 0));
    expected_digest[0] ^= 1;
    status = NCryptVerifySignature(created, NULL, expected_digest, sizeof(expected_digest), signature, length, 0);
    if (status != NTE_BAD_SIGNATURE) { fprintf(stderr, "Modified message not refused\n"); goto done; }
    result = 0;
done:
    kvp_cng_close_machine_signer(&opened);
    if (created) {
        status = NCryptDeleteKey(created, 0);
        if (status != ERROR_SUCCESS) { fwprintf(stderr, L"Fixture key cleanup failed: %ls (0x%08lx)\n", name, (unsigned long)status); NCryptFreeObject(created); result = 1; }
    }
    if (provider) NCryptFreeObject(provider);
    SecureZeroMemory(signature, sizeof(signature));
    if (result == 0) {
        puts("PASS: existing non-exportable machine CNG key opened, signed, verified, refusals checked, fixture key removed.");
        puts("SCOPE: local component only; no strongSwan, revocation, IKE SA or traffic tested.");
    }
    return result;
}
