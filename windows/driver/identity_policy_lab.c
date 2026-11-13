#include "identity_policy_lab.h"
#include <string.h>

static int valid(const uint8_t mac[6], size_t length) {
    static const uint8_t zero[6] = {0};
    return mac != NULL && length == 6 && (mac[0] & 1u) == 0 &&
        memcmp(mac, zero, 6) != 0;
}

KvpIdentityResult KvpIdentityAcquire(const KvpIdentityOps *ops, uint8_t out[6]) {
    uint8_t candidate[6] = {0}, check[6] = {0};
    size_t length = 0, check_length = 0;
    KvpIdentityRead state;
    int generated = 0;
    if (!ops || !out || !ops->read || !ops->random_bytes || !ops->reserve ||
        !ops->release || !ops->write) return KVP_ID_INVALID;
    memset(out, 0, 6);
    state = ops->read(ops->context, candidate, &length);
    if (state == KVP_ID_READ_ERROR) return KVP_ID_IO_ERROR;
    if (state == KVP_ID_ABSENT) {
        if (!ops->random_bytes(ops->context, candidate)) return KVP_ID_RANDOM_ERROR;
        candidate[0] = (uint8_t)((candidate[0] & 0xfcu) | 2u);
        length = 6;
        generated = 1;
    } else if (state != KVP_ID_FOUND) return KVP_ID_IO_ERROR;
    if (!valid(candidate, length)) return KVP_ID_INVALID;
    if (!ops->reserve(ops->context, candidate)) return KVP_ID_COLLISION;
    if (generated && (!ops->write(ops->context, candidate) ||
        ops->read(ops->context, check, &check_length) != KVP_ID_FOUND ||
        !valid(check, check_length) || memcmp(candidate, check, 6) != 0)) {
        ops->release(ops->context, candidate);
        return KVP_ID_IO_ERROR;
    }
    memcpy(out, candidate, 6);
    return KVP_ID_OK;
}
