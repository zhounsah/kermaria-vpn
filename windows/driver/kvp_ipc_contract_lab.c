#include "kvp_ipc_contract_lab.h"

static uint32_t Read32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t Read64(const uint8_t *p)
{
    return (uint64_t)Read32(p) | (uint64_t)Read32(p + 4) << 32;
}

static int Nonzero(const uint8_t *p)
{
    size_t i;
    for (i = 0; i < 16; ++i) if (p[i] != 0) return 1;
    return 0;
}

static int Equal16(const uint8_t *a, const uint8_t *b)
{
    size_t i;
    for (i = 0; i < 16; ++i) if (a[i] != b[i]) return 0;
    return 1;
}

int KvpIpcParseLab(const uint8_t *input, size_t length,
                   const KvpIpcBindingLab *binding, KvpIpcRequestLab *result)
{
    uint32_t payload;
    if (result == NULL) return 0;
    result->operation = 0;
    result->frame = NULL;
    result->frame_length = 0;
    if (input == NULL || binding == NULL || length < KVP_IPC_HEADER_SIZE ||
        !Nonzero(binding->instance) || !Nonzero(binding->organization) || binding->generation == 0) return 0;
    if (input[0] != 'K' || input[1] != 'V' || input[2] != 'K' || input[3] != '1' ||
        input[4] != 1 || input[6] != 0 || input[7] != 0 ||
        !Equal16(input + 8, binding->instance) ||
        !Equal16(input + 24, binding->organization) ||
        Read64(input + 40) != binding->generation || Read32(input + 52) != 0) return 0;
    payload = Read32(input + 48);
    if (payload > KVP_IPC_MAX_FRAME || length - KVP_IPC_HEADER_SIZE != payload) return 0;
    if ((input[5] == KVP_IPC_TX_PULL && payload != 0) ||
        (input[5] == KVP_IPC_RX_PUSH && payload < KVP_IPC_MIN_FRAME) ||
        (input[5] != KVP_IPC_TX_PULL && input[5] != KVP_IPC_RX_PUSH)) return 0;
    result->operation = input[5];
    result->frame = payload == 0 ? NULL : input + KVP_IPC_HEADER_SIZE;
    result->frame_length = payload;
    return 1;
}
