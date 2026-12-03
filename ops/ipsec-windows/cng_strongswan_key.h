#ifndef KVP_CNG_STRONGSWAN_KEY_H
#define KVP_CNG_STRONGSWAN_KEY_H

#include <winsock2.h>
#include <windows.h>
#include <credentials/keys/private_key.h>
#include <credentials/certificates/certificate.h>

/* LAB component: cert_sha256 is an independently authorized exact DER pin.
 * This function does not establish certificate trust or check revocation.
 * The caller must enforce both before exposing this key to a credential set.
 * Signing supports P-256/SHA-256 in RFC 4754 raw and ASN.1 DER formats only;
 * certificate validity is rechecked per signature, but revocation is not.
 * No registration, product activation or key creation is performed here. */
private_key_t *kvp_cng_strongswan_key_create(const WCHAR *name, size_t name_len,
                                              certificate_t *cert,
                                              const BYTE cert_sha256[32]);
#ifdef KVP_CNG_FIXTURE
/* Exposed only to the isolated component fixture, never the product build. */
bool kvp_cng_fixture_p256_raw_to_der(const BYTE raw[64], chunk_t *out);
#endif
#endif
