/* Local component fixture: fake strongSwan certificate/public-key objects and
 * ephemeral CNG signer. No certificate store, machine key, VM or network. */
#include "../../../ops/ipsec-windows/cng_strongswan_key.h"
#include "../../../ops/ipsec-windows/cng_ecdsa_sign.h"
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static NCRYPT_KEY_HANDLE fixture_key, other_key;
static int opens, mismatch, expired;
chunk_t chunk_empty = { NULL, 0 };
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
static const BYTE fake_der[] = { 0x30, 0x03, 0x02, 0x01, 0x01 }; /* Deliberately not a real certificate. */
static bool cert_encoding(certificate_t *c, cred_encoding_type_t type, chunk_t *out) {
    (void)c; if (type != CERT_ASN1_DER) return FALSE;
    out->ptr = malloc(sizeof(fake_der)); if (!out->ptr) return FALSE;
    memcpy(out->ptr, fake_der, sizeof(fake_der)); out->len = sizeof(fake_der); return TRUE;
}
static certificate_t cert = { .get_type=cert_type, .get_public_key=cert_key, .get_validity=cert_valid, .get_encoding=cert_encoding };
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
    CHECK(key->get_type(key)==KEY_ECDSA && key->get_keysize(key)==256);
    CHECK(!key->get_encoding(key,PRIVKEY_ASN1_DER,&encoded) && !encoded.ptr);
    CHECK(!key->sign(key,SIGN_ECDSA_WITH_SHA256_DER,NULL,data,&sig) && !sig.ptr);
    CHECK(key->sign(key,SIGN_ECDSA_256,NULL,data,&sig) && sig.len==64);
    CHECK(pub_verify(&pub,SIGN_ECDSA_256,NULL,data,sig)); msg[0]^=1;
    CHECK(!pub_verify(&pub,SIGN_ECDSA_256,NULL,data,sig)); free(sig.ptr);
    key->destroy(key); NCryptFreeObject(other_key); NCryptFreeObject(other_provider);
    puts("PASS: isolated bridge fixture, pin/expiry/mismatch/unsupported scheme/refusal and native ephemeral ECDSA verification");
    puts("LIMIT: fake certificate/public-key objects; no machine key, real X509 chain, revocation, charon or IKE tested");
    return 0;
}
