#ifndef KVP_IPC_CONTRACT_LAB_H
#define KVP_IPC_CONTRACT_LAB_H

/* LAB_ONLY pure parser: no device, IOCTL, locking, authorization or ownership. */
#if defined(_MSC_VER) && defined(NDIS_SUPPORT_NDIS6)
#include "kvp_ndis.h"
typedef UCHAR KvpIpcByte;
typedef ULONG KvpIpcU32;
typedef ULONG64 KvpIpcU64;
typedef SIZE_T KvpIpcSize;
#else
#include <stddef.h>
#include <stdint.h>
typedef uint8_t KvpIpcByte;
typedef uint32_t KvpIpcU32;
typedef uint64_t KvpIpcU64;
typedef size_t KvpIpcSize;
#endif

#define KVP_IPC_HEADER_SIZE 56u
#define KVP_IPC_MAX_FRAME 1518u
#define KVP_IPC_MIN_FRAME 60u
#define KVP_IPC_TX_PULL 1u
#define KVP_IPC_RX_PUSH 2u

typedef struct KvpIpcBindingLab {
    KvpIpcByte instance[16];
    KvpIpcByte organization[16];
    KvpIpcU64 generation;
} KvpIpcBindingLab;

typedef struct KvpIpcRequestLab {
    KvpIpcByte operation;
    const KvpIpcByte *frame; /* borrowed; valid only during input buffer lifetime */
    KvpIpcSize frame_length;
} KvpIpcRequestLab;

/* Caller supplies an already authorized, stable binding; never derive it from input. */
int KvpIpcParseLab(const KvpIpcByte *input, KvpIpcSize length,
                   const KvpIpcBindingLab *binding, KvpIpcRequestLab *result);
#endif
