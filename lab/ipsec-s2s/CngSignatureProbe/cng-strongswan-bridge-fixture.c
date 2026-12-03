/* Local component fixture: fake strongSwan certificate/public-key objects and
 * ephemeral CNG signer. No certificate store, machine key, VM or network. */
#include "../../../ops/ipsec-windows/cng_strongswan_key.h"
#include "../../../ops/ipsec-windows/cng_ecdsa_sign.h"
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static NCRYPT_KEY_HANDLE fixture_key, other_key;
static int opens, mismatch, expired, cert_refs;
chunk_t chunk_empty = { NULL, 0 };
void memwipe_noinline(void *ptr, size_t length) { SecureZeroMemory(ptr, length); }
bool private_key_equals(private_key_t *a, private_key_t *b) { return a == b; }
bool private_key_belongs_to(private_key_t *a, public_key_t *b) { (void)a; (void)b; return FALSE; }
bool private_key_has_fingerprint(private_key_t *a, chunk_t b) { (void)a; (void)b; return FALSE; }

SECURITY_STATUS kvp_cng_open_machine_signer(const WCHAR *name, size_t n, kvp_cng_machine_signer *signer) {
    DWORD policy = 0, usage = NCRYPT_ALLOW_SIGNING_FLAG; SECURITY_STATUS s;
    if (!name || n != 7 || wcsncmp(name, L"fixture", n)) return NTE_INVALID_PARAMETER;
    opens++;
    s = NCryptOpenStorageProvider(&signer->provider, MS_KEY_STORAGE_PROVIDER, 0);
    if (s == ERROR_SUCCESS) s = NCryptCreatePersistedKey(signer->provider, &signer->key, NCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0);
    if (s == ERROR_SUCCESS) s = NCryptSetProperty(signer->key, NCRYPT_EXPORT_POLICY_PROPERTY, (PBYTE)&policy, sizeof(policy), 0);
    if (s == ERROR_SUCCESS) s = NCryptSetProperty(signer->key, NCRYPT_KEY_USAGE_PROPERTY, (PBYTE)&usage, sizeof(usage), 0);
    if (s == ERROR_SUCCESS) s = NCryptFinalizeKey(signer->key, 0);
    if (s == ERROR_SUCCESS) fixture_key = signer->key;
    return s;
}
static int sha256(const BYTE *data, DWORD len, BYTE digest[32]) {
    BCRYPT_ALG_HANDLE alg = NULL; BCRYPT_HASH_HANDLE hash = NULL; int ok = 0;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0) goto end;
    if (BCryptCreateHash(alg, &hash, NULL, 0, NULL, 0, 0) < 0) goto end;
    if (BCryptHashData(hash, (PUCHAR)data, len, 0) < 0) goto end;
    if (BCryptFinishHash(hash, digest, 32, 0) < 0) goto end;
    ok = 1;
end: if (hash) BCryptDestroyHash(hash); if (alg) BCryptCloseAlgorithmProvider(alg, 0); return ok;
}
static key_type_t pub_type(public_key_t *p) { (void)p; return KEY_ECDSA; }
static int pub_size(public_key_t *p) { (void)p; return 256; }
static public_key_t *pub_ref(public_key_t *p) { return p; }
static void pub_destroy(public_key_t *p) { (void)p; }
static bool pub_verify(public_key_t *p, signature_scheme_t s, void *params, chunk_t data, chunk_t sig) {
    BYTE digest[32]; (void)p;
    return s == SIGN_ECDSA_256 && !params && sha256(data.ptr, (DWORD)data.len, digest) &&
        NCryptVerifySignature(mismatch ? other_key : fixture_key, NULL, digest, sizeof(digest), sig.ptr, (DWORD)sig.len, 0) == ERROR_SUCCESS;
}
static public_key_t pub = { .get_type=pub_type, .get_keysize=pub_size, .get_ref=pub_ref, .destroy=pub_destroy, .verify=pub_verify };
static certificate_type_t cert_type(certificate_t *c) { (void)c; return CERT_X509; }
static public_key_t *cert_key(certificate_t *c) { (void)c; return &pub; }
static bool cert_valid(certificate_t *c, time_t *when, time_t *before, time_t *after) { (void)c;(void)when;(void)before;(void)after; return !expired; }
static certificate_t *cert_ref(certificate_t *c) { cert_refs++; return c; }
static void cert_destroy(certificate_t *c) { (void)c; cert_refs--; }
static const BYTE fake_der[] = { 0x30, 0x03, 0x02, 0x01, 0x01 }; /* Deliberately not a real certificate. */
static bool cert_encoding(certificate_t *c, cred_encoding_type_t type, chunk_t *out) {
    (void)c; if (type != CERT_ASN1_DER) return FALSE;
    out->ptr = malloc(sizeof(fake_der)); if (!out->ptr) return FALSE;
    memcpy(out->ptr, fake_der, sizeof(fake_der)); out->len = sizeof(fake_der); return TRUE;
}
static certificate_t cert = { .get_type=cert_type, .get_public_key=cert_key, .get_validity=cert_valid, .get_encoding=cert_encoding, .get_ref=cert_ref, .destroy=cert_destroy };
/* Independent, deliberately strict DER reader used only by the fixture. */
static int der_to_raw(chunk_t der, BYTE raw[64]) {
    size_t i, p = 2;
    if (!der.ptr || der.len < 8 || der.len > 72 || der.ptr[0] != 0x30 || der.ptr[1] != der.len - 2) return 0;
    memset(raw, 0, 64);
    for (i = 0; i < 2; i++) {
        size_t len;
        if (p + 2 > der.len || der.ptr[p++] != 0x02) return 0;
        len = der.ptr[p++];
        if (!len || len > 33 || p + len > der.len || (der.ptr[p] & 0x80)) return 0;
        if (len > 1 && der.ptr[p] == 0) {
            if (!(der.ptr[p + 1] & 0x80)) return 0;
            p++; len--;
        }
        if (len > 32) return 0;
        memcpy(raw + i * 32 + 32 - len, der.ptr + p, len); p += len;
    }
    return p == der.len;
}
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); return 1; } } while (0)
int main(void) {
    BYTE pin[32], bad[32]; BYTE msg[]="fixture-message"; chunk_t data=chunk_create(msg,sizeof(msg)-1), sig=chunk_empty, encoded=chunk_empty;
    private_key_t *key; NCRYPT_PROV_HANDLE other_provider = 0;
    CHECK(NCryptOpenStorageProvider(&other_provider, MS_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS);
    CHECK(NCryptCreatePersistedKey(other_provider, &other_key, NCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0) == ERROR_SUCCESS);
    CHECK(NCryptFinalizeKey(other_key, 0) == ERROR_SUCCESS);
    CHECK(sha256(fake_der, sizeof(fake_der), pin)); memcpy(bad,pin,32); bad[0]^=1;
    CHECK(!kvp_cng_strongswan_key_create(L"fixture",7,&cert,bad) && opens==0);
    expired=1; CHECK(!kvp_cng_strongswan_key_create(L"fixture",7,&cert,pin) && opens==0); expired=0;
    mismatch=1; CHECK(!kvp_cng_strongswan_key_create(L"fixture",7,&cert,pin)); mismatch=0;
    CHECK(!kvp_cng_strongswan_key_create(L"other",5,&cert,pin));
    key=kvp_cng_strongswan_key_create(L"fixture",7,&cert,pin); CHECK(key);
    CHECK(cert_refs==1);
    CHECK(key->get_type(key)==KEY_ECDSA && key->get_keysize(key)==256);
    CHECK(!key->get_encoding(key,PRIVKEY_ASN1_DER,&encoded) && !encoded.ptr);
    CHECK(!key->sign(key,SIGN_ECDSA_WITH_SHA384_DER,NULL,data,&sig) && !sig.ptr);
    CHECK(!key->sign(key,SIGN_ECDSA_WITH_SHA256_DER,(void*)1,data,&sig) && !sig.ptr);
    expired=1;
    CHECK(!key->sign(key,SIGN_ECDSA_256,NULL,data,&sig) && !sig.ptr);
    CHECK(!key->sign(key,SIGN_ECDSA_WITH_SHA256_DER,NULL,data,&sig) && !sig.ptr);
    expired=0;
#ifdef KVP_CNG_FIXTURE
    {
        BYTE input[64] = {0}, decoded[64] = {0};
        CHECK(!kvp_cng_fixture_p256_raw_to_der(input, &sig) && !sig.ptr);
        input[31] = 1;
        CHECK(!kvp_cng_fixture_p256_raw_to_der(input, &sig) && !sig.ptr);
        input[31] = 0; input[63] = 1;
        CHECK(!kvp_cng_fixture_p256_raw_to_der(input, &sig) && !sig.ptr);
        memset(input, 0, sizeof(input));
        input[31] = 1; input[32] = 0x80; input[63] = 2;
        CHECK(kvp_cng_fixture_p256_raw_to_der(input, &sig));
        CHECK(der_to_raw(sig, decoded) && !memcmp(input, decoded, 64));
        free(sig.ptr); sig = chunk_empty;
        memset(input, 0, sizeof(input)); input[0] = 0x80; input[63] = 1;
        CHECK(kvp_cng_fixture_p256_raw_to_der(input, &sig));
        CHECK(der_to_raw(sig, decoded) && !memcmp(input, decoded, 64));
        free(sig.ptr); sig = chunk_empty;
        CHECK(!kvp_cng_fixture_p256_raw_to_der(NULL, &sig));
    }
#endif
    {
        BYTE raw[64], digest[32]; size_t i;
        CHECK(sha256(data.ptr, (DWORD)data.len, digest));
        for (i = 0; i < 128; i++) {
            CHECK(key->sign(key,SIGN_ECDSA_WITH_SHA256_DER,NULL,data,&sig));
            CHECK(der_to_raw(sig, raw));
            CHECK(NCryptVerifySignature(fixture_key, NULL, digest, sizeof(digest), raw, sizeof(raw), 0) == ERROR_SUCCESS);
            free(sig.ptr); sig = chunk_empty;
        }
    }
    CHECK(key->sign(key,SIGN_ECDSA_256,NULL,data,&sig) && sig.len==64);
    CHECK(pub_verify(&pub,SIGN_ECDSA_256,NULL,data,sig)); msg[0]^=1;
    CHECK(!pub_verify(&pub,SIGN_ECDSA_256,NULL,data,sig)); free(sig.ptr);
    key->destroy(key); CHECK(cert_refs==0); NCryptFreeObject(other_key); NCryptFreeObject(other_provider);
    puts("PASS: isolated bridge fixture; pin/expiry/mismatch/refusals and 128 native ephemeral P-256 DER signatures verified");
    puts("LIMIT: fake certificate/public-key objects; no machine key, real X509 chain, revocation, charon or IKE tested");
    return 0;
}
