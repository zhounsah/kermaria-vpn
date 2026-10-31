#ifndef KVP_IDENTITY_POLICY_LAB_H
#define KVP_IDENTITY_POLICY_LAB_H
#include <stddef.h>
#include <stdint.h>

/* LAB_ONLY model: callbacks are supplied by the caller, not Windows APIs. */
typedef enum { KVP_ID_FOUND, KVP_ID_ABSENT, KVP_ID_READ_ERROR } KvpIdentityRead;
typedef enum { KVP_ID_OK, KVP_ID_INVALID, KVP_ID_IO_ERROR, KVP_ID_RANDOM_ERROR, KVP_ID_COLLISION } KvpIdentityResult;
typedef struct {
    KvpIdentityRead (*read)(void *, uint8_t[6], size_t *);
    int (*random_bytes)(void *, uint8_t[6]);
    int (*reserve)(void *, const uint8_t[6]);
    void (*release)(void *, const uint8_t[6]);
    int (*write)(void *, const uint8_t[6]);
    void *context;
} KvpIdentityOps;
KvpIdentityResult KvpIdentityAcquire(const KvpIdentityOps *ops, uint8_t out[6]);
#endif
