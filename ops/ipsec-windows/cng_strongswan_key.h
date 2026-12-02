#ifndef KVP_CNG_STRONGSWAN_KEY_H
#define KVP_CNG_STRONGSWAN_KEY_H

#include <winsock2.h>
#include <windows.h>
#include <credentials/keys/private_key.h>
#include <credentials/certificates/certificate.h>

/* LAB component: cert_sha256 is an independently authorized exact DER pin.
 * This function does not establish certificate trust or check revocation.
 * The caller must enforce both before exposing this key to a credential set.
 * No registration, product activation or key creation is performed here. */
private_key_t *kvp_cng_strongswan_key_create(const WCHAR *name, size_t name_len,
                                              certificate_t *cert,
                                              const BYTE cert_sha256[32]);
#endif
