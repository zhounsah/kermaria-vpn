/* LAB component probe, deliberately not a certificate authorization path.
 * No credential set, trust anchor, revocation setting or charon is changed.
 * X.509 is parsed by strongSwan; its trust chain and revocation are NOT tested.
 * Do not run until explicitly authorized with a dedicated LAB machine key,
 * a separately authorized short-lived certificate and isolated configuration. */
#include "../../../ops/ipsec-windows/cng_strongswan_key.h"
#include <library.h>
#include <credentials/builder.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static bool parse_pin(const char *text, BYTE pin[32]) {
    size_t i;
    if (!text || strlen(text) != 64) return FALSE;
    for (i = 0; i < 32; i++) {
        int hi = digit(text[i * 2]), lo = digit(text[i * 2 + 1]);
        if (hi < 0 || lo < 0) return FALSE;
        pin[i] = (BYTE)((hi << 4) | lo);
    }
    return TRUE;
}
static bool read_der(const char *path, chunk_t *data) {
    FILE *f = NULL; long size; bool ok = FALSE;
    *data = chunk_empty;
    f = fopen(path, "rb"); if (!f) return FALSE;
    if (fseek(f, 0, SEEK_END) || (size = ftell(f)) <= 0 || size > 1048576 || fseek(f, 0, SEEK_SET)) goto done;
    data->ptr = malloc((size_t)size); if (!data->ptr) goto done;
    data->len = (size_t)size;
    if (fread(data->ptr, 1, data->len, f) != data->len) goto done;
    ok = TRUE;
done:
    fclose(f);
    if (!ok) { free(data->ptr); *data = chunk_empty; }
    return ok;
}
int main(int argc, char **argv) {
    BYTE pin[32] = {0}; WCHAR key_name[129] = {0}; chunk_t der = chunk_empty, sig = chunk_empty;
    certificate_t *cert = NULL; public_key_t *pub = NULL; private_key_t *key = NULL;
    const BYTE message[] = "Kermaria CNG expiry LAB component fixture";
    chunk_t input = chunk_create((BYTE*)message, sizeof(message) - 1);
    char *end = NULL; unsigned long max_seconds; time_t now, not_after = 0, wall_start, wall_end;
    ULONGLONG deadline, tick_start, tick_end; double elapsed, wall_elapsed; int result = 1, initialized = 0;
    if (argc != 6 || strncmp(argv[2], "kvp-lab-expiry-", 15) || strlen(argv[2]) > 128 ||
        !parse_pin(argv[4], pin)) { fputs("BLOCKED: invalid LAB probe arguments\n", stderr); return 2; }
    max_seconds = strtoul(argv[5], &end, 10);
    if (!argv[5][0] || !end || *end || max_seconds < 1 || max_seconds > 300 ||
        !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, argv[2], -1, key_name, 129)) {
        fputs("BLOCKED: invalid LAB probe bounds\n", stderr); return 2;
    }
    /* argv[1] is an independently supplied isolated strongSwan config path. */
    if (!library_init(argv[1], "kvp-cng-expiry-lab")) { library_deinit(); fputs("BLOCKED: library initialization\n", stderr); goto done; }
    initialized = 1;
    if (!lib->plugins->load(lib->plugins, "openssl x509 revocation constraints")) { fputs("BLOCKED: plugins\n", stderr); goto done; }
    if (!read_der(argv[3], &der)) { fputs("BLOCKED: DER input\n", stderr); goto done; }
    cert = lib->creds->create(lib->creds, CRED_CERTIFICATE, CERT_X509, BUILD_BLOB_ASN1_DER, der, BUILD_END);
    if (!cert || !cert->get_validity(cert, NULL, NULL, &not_after)) { fputs("BLOCKED: certificate not currently valid\n", stderr); goto done; }
    now = time(NULL);
    if (now == (time_t)-1 || difftime(not_after, now) < 0 || difftime(not_after, now) > (double)max_seconds - 1) {
        fputs("BLOCKED: certificate expiry outside bounded window\n", stderr); goto done;
    }
    key = kvp_cng_strongswan_key_create(key_name, wcslen(key_name), cert, pin);
    if (!key) { fputs("BLOCKED: key, certificate pin or binding\n", stderr); goto done; }
    pub = cert->get_public_key(cert);
    if (!pub || !key->sign(key, SIGN_ECDSA_256, NULL, input, &sig) ||
        !pub->verify(pub, SIGN_ECDSA_256, NULL, input, sig)) { fputs("FAIL: signing or verification\n", stderr); goto done; }
    free(sig.ptr); sig = chunk_empty;
    wall_start = time(NULL); tick_start = GetTickCount64();
    if (wall_start == (time_t)-1) { fputs("BLOCKED: wall clock unavailable\n", stderr); goto done; }
    deadline = tick_start + (ULONGLONG)max_seconds * 1000;
    while (cert->get_validity(cert, NULL, NULL, NULL) && GetTickCount64() < deadline) Sleep(100);
    if (cert->get_validity(cert, NULL, NULL, NULL)) { fputs("BLOCKED: expiry not observed within monotonic deadline\n", stderr); goto done; }
    tick_end = GetTickCount64(); wall_end = time(NULL);
    elapsed = (double)(tick_end - tick_start) / 1000.0; wall_elapsed = difftime(wall_end, wall_start);
    if (wall_end == (time_t)-1 || wall_end <= not_after || wall_elapsed < 0 || wall_elapsed < elapsed - 3.0 || wall_elapsed > elapsed + 3.0) {
        fputs("BLOCKED: expiry or wall clock continuity unconfirmed\n", stderr); goto done;
    }
    if (key->sign(key, SIGN_ECDSA_256, NULL, input, &sig) || sig.ptr) { fputs("FAIL: expired raw signature accepted\n", stderr); goto done; }
    if (key->sign(key, SIGN_ECDSA_WITH_SHA256_DER, NULL, input, &sig) || sig.ptr) { fputs("FAIL: expired DER signature accepted\n", stderr); goto done; }
    puts("PASS: component signature verified before expiry; held bridge refused both signature schemes after expiry");
    puts("LIMIT: no chain, revocation, credential registration, charon or IKE validation");
    result = 0;
done:
    free(sig.ptr); free(der.ptr);
    if (pub) pub->destroy(pub);
    if (key) key->destroy(key);
    if (cert) cert->destroy(cert);
    if (initialized) library_deinit();
    SecureZeroMemory(pin, sizeof(pin)); SecureZeroMemory(key_name, sizeof(key_name));
    return result;
}
