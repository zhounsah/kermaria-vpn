#ifndef KVP_IPC_CONTRACT_LAB_H
#define KVP_IPC_CONTRACT_LAB_H

/* LAB_ONLY pure parser: no device, IOCTL, locking, authorization or ownership. */
#include <stddef.h>
#include <stdint.h>

#define KVP_IPC_HEADER_SIZE 56u
#define KVP_IPC_MAX_FRAME 1518u
#define KVP_IPC_MIN_FRAME 60u
#define KVP_IPC_TX_PULL 1u
#define KVP_IPC_RX_PUSH 2u

typedef struct KvpIpcBindingLab {
    uint8_t instance[16];
    uint8_t organization[16];
    uint64_t generation;
} KvpIpcBindingLab;

typedef struct KvpIpcRequestLab {
    uint8_t operation;
    const uint8_t *frame; /* borrowed; valid only during input buffer lifetime */
    size_t frame_length;
} KvpIpcRequestLab;

/* Caller supplies an already authorized, stable binding; never derive it from input. */
int KvpIpcParseLab(const uint8_t *input, size_t length,
                   const KvpIpcBindingLab *binding, KvpIpcRequestLab *result);
#endif
