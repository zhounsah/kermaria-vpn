/* Isolated strongSwan 6.1.0 private_key_t bridge; not registered with charon. */
#include "cng_strongswan_key.h"
#include "cng_ecdsa_sign.h"
#include <asn1/asn1.h>
#include <bcrypt.h>
#include <stdlib.h>

typedef struct {
    private_key_t public;
    refcount_t refs;
    kvp_cng_machine_signer signer;
    public_key_t *pubkey;
    certificate_t *cert;
} cng_key_t;

METHOD(private_key_t, key_type, key_type_t, cng_key_t *this) { return KEY_ECDSA; }
METHOD(private_key_t, key_size, int, cng_key_t *this) { return 256; }
METHOD(private_key_t, public_part, public_key_t*, cng_key_t *this) { return this->pubkey->get_ref(this->pubkey); }
METHOD(private_key_t, fingerprint, bool, cng_key_t *this, cred_encoding_type_t type, chunk_t *fp) {
    return this->pubkey->get_fingerprint(this->pubkey, type, fp);
}
METHOD(private_key_t, encode, bool, cng_key_t *this, cred_encoding_type_t type, chunk_t *out) {
    if (out) *out = chunk_empty;
    return FALSE;
}
METHOD(private_key_t, decrypt_data, bool, cng_key_t *this, encryption_scheme_t scheme,
       void *params, chunk_t data, chunk_t *out) {
    if (out) *out = chunk_empty;
    return FALSE;
}

/* RFC 4754 contains fixed-width unsigned integers; DER uses minimal positive
 * ASN.1 INTEGERs. Use strongSwan's encoder after removing redundant zeros. */
static bool p256_raw_to_der(const BYTE raw[64], chunk_t *out) {
    chunk_t r = chunk_create((BYTE*)raw, 32), s = chunk_create((BYTE*)raw + 32, 32);
    while (r.len > 1 && r.ptr[0] == 0) { r.ptr++; r.len--; }
    while (s.len > 1 && s.ptr[0] == 0) { s.ptr++; s.len--; }
    if ((r.len == 1 && r.ptr[0] == 0) || (s.len == 1 && s.ptr[0] == 0)) return FALSE;
    *out = asn1_wrap(ASN1_SEQUENCE, "mm", asn1_integer("c", r), asn1_integer("c", s));
    return out->ptr != NULL;
}
#ifdef KVP_CNG_FIXTURE
bool kvp_cng_fixture_p256_raw_to_der(const BYTE raw[64], chunk_t *out) {
    if (!raw || !out) return FALSE;
    *out = chunk_empty;
    return p256_raw_to_der(raw, out);
}
#endif
METHOD(private_key_t, sign_data, bool, cng_key_t *this, signature_scheme_t scheme,
       void *params, chunk_t data, chunk_t *out) {
    BYTE raw[64] = {0}; DWORD len = 0; SECURITY_STATUS status;
    if (!out) return FALSE;
    *out = chunk_empty;
    if ((scheme != SIGN_ECDSA_256 && scheme != SIGN_ECDSA_WITH_SHA256_DER) || params || !data.ptr || data.len > 1048576 ||
        !this->cert || !this->cert->get_validity(this->cert, NULL, NULL, NULL)) return FALSE;
    status = kvp_cng_sign_p256_message(this->signer.key, data.ptr, (DWORD)data.len, raw, sizeof(raw), &len);
    if (status != ERROR_SUCCESS || len != sizeof(raw)) { SecureZeroMemory(raw, sizeof(raw)); return FALSE; }
    if (scheme == SIGN_ECDSA_WITH_SHA256_DER) {
        bool result = p256_raw_to_der(raw, out);
        SecureZeroMemory(raw, sizeof(raw));
        return result;
    }
    out->ptr = malloc(sizeof(raw));
    if (out->ptr) { memcpy(out->ptr, raw, sizeof(raw)); out->len = sizeof(raw); }
    SecureZeroMemory(raw, sizeof(raw));
    return out->ptr != NULL;
}
METHOD(private_key_t, get_ref, private_key_t*, cng_key_t *this) { ref_get(&this->refs); return &this->public; }
METHOD(private_key_t, destroy, void, cng_key_t *this) {
    if (ref_put(&this->refs)) { if (this->pubkey) this->pubkey->destroy(this->pubkey); if (this->cert) this->cert->destroy(this->cert); kvp_cng_close_machine_signer(&this->signer); free(this); }
}

static bool exact_certificate_pin(certificate_t *cert, const BYTE pin[32]) {
    BCRYPT_ALG_HANDLE alg = NULL; BCRYPT_HASH_HANDLE hash = NULL;
    BYTE digest[32] = {0}, difference = 0; chunk_t der = chunk_empty; size_t i; bool ok = FALSE;
    if (!cert || !pin || cert->get_type(cert) != CERT_X509 ||
        !cert->get_encoding(cert, CERT_ASN1_DER, &der) || !der.ptr || !der.len || der.len > 1048576) goto done;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0 ||
        BCryptCreateHash(alg, &hash, NULL, 0, NULL, 0, 0) < 0 ||
        BCryptHashData(hash, der.ptr, (ULONG)der.len, 0) < 0 ||
        BCryptFinishHash(hash, digest, sizeof(digest), 0) < 0) goto done;
    for (i = 0; i < sizeof(digest); i++) difference |= digest[i] ^ pin[i];
    ok = difference == 0;
done:
    SecureZeroMemory(digest, sizeof(digest));
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    free(der.ptr);
    return ok;
}

private_key_t *kvp_cng_strongswan_key_create(const WCHAR *name, size_t name_len,
                                              certificate_t *cert, const BYTE pin[32]) {
    cng_key_t *this; BYTE challenge[32] = {0}; chunk_t data, signature = chunk_empty; bool valid = FALSE;
    if (!exact_certificate_pin(cert, pin) || !cert->get_validity(cert, NULL, NULL, NULL)) return NULL;
    this = calloc(1, sizeof(*this)); if (!this) return NULL;
    this->refs = 1;
    this->public = (private_key_t){ .get_type = _key_type, .sign = _sign_data,
        .decrypt = _decrypt_data, .get_keysize = _key_size, .get_public_key = _public_part,
        .equals = private_key_equals, .belongs_to = private_key_belongs_to,
        .get_fingerprint = _fingerprint, .has_fingerprint = private_key_has_fingerprint,
        .get_encoding = _encode, .get_ref = _get_ref, .destroy = _destroy };
    this->cert = cert->get_ref(cert);
    if (!this->cert) goto done;
    this->pubkey = cert->get_public_key(cert);
    if (!this->pubkey || this->pubkey->get_type(this->pubkey) != KEY_ECDSA ||
        this->pubkey->get_keysize(this->pubkey) != 256 ||
        kvp_cng_open_machine_signer(name, name_len, &this->signer) != ERROR_SUCCESS ||
        BCryptGenRandom(NULL, challenge, sizeof(challenge), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) goto done;
    data = chunk_create(challenge, sizeof(challenge));
    if (!_sign_data(&this->public, SIGN_ECDSA_256, NULL, data, &signature)) goto done;
    valid = this->pubkey->verify(this->pubkey, SIGN_ECDSA_256, NULL, data, signature);
done:
    SecureZeroMemory(challenge, sizeof(challenge)); free(signature.ptr);
    if (!valid) { _destroy(&this->public); return NULL; }
    return &this->public;
}
