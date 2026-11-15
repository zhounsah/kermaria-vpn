#include "kvp_data_v2_lab.h"

static KvpIpcU32 KvpV2Read32(const KvpIpcByte *p)
{
    return (KvpIpcU32)p[0] | ((KvpIpcU32)p[1] << 8) |
        ((KvpIpcU32)p[2] << 16) | ((KvpIpcU32)p[3] << 24);
}
static KvpIpcU64 KvpV2Read64(const KvpIpcByte *p)
{
    KvpIpcU64 result = 0; unsigned i;
    for (i = 0; i < 8; ++i) result |= (KvpIpcU64)p[i] << (8 * i);
    return result;
}
static void KvpV2Write32(KvpIpcByte *p, KvpIpcU32 value)
{
    unsigned i; for (i = 0; i < 4; ++i) p[i] = (KvpIpcByte)(value >> (8 * i));
}
int KvpDataV2ParseLab(const KvpIpcByte *input, KvpIpcSize length,
    const KvpIpcBindingLab *binding, KvpDataV2RequestLab *request)
{
    KvpIpcSize offset = KVP_DATA_V2_REQUEST_SIZE;
    KvpIpcU32 i, operation, count, body;
    if (!request) return 0;
    request->operation = request->count = request->body_bytes = 0;
    request->event_handle = 0;
    for (i = 0; i < KVP_DATA_V2_MAX_FRAMES; ++i) {
        request->frames[i].bytes = 0; request->frames[i].length = 0;
    }
    if (!input || !binding || length < KVP_DATA_V2_REQUEST_SIZE || length > KVP_DATA_V2_MAX_REQUEST ||
        input[0] != 'K' || input[1] != 'V' || input[2] != 'D' || input[3] != '2' ||
        input[4] != 2 || input[5] != 0 || input[7] != 0 || !binding->generation ||
        KvpV2Read64(input + 40) != binding->generation) return 0;
    for (i = 0; i < 16; ++i)
        if (input[8 + i] != binding->instance[i] || input[24 + i] != binding->organization[i]) return 0;
    operation = input[6]; count = KvpV2Read32(input + 48); body = KvpV2Read32(input + 52);
    if (operation < KVP_DATA_V2_TX || operation > KVP_DATA_V2_STATS ||
        body != length - KVP_DATA_V2_REQUEST_SIZE || body > KVP_DATA_V2_MAX_BODY ||
        (operation != KVP_DATA_V2_NOTIFY && KvpV2Read64(input + 56))) return 0;
    if (operation == KVP_DATA_V2_TX) {
        if (!count || count > KVP_DATA_V2_MAX_FRAMES || body) return 0;
    } else if (operation == KVP_DATA_V2_RX) {
        if (!count || count > KVP_DATA_V2_MAX_FRAMES) return 0;
        for (i = 0; i < count; ++i) {
            KvpIpcU32 size;
            if (length - offset < 4) return 0;
            size = KvpV2Read32(input + offset); offset += 4;
            if (size < KVP_IPC_MIN_FRAME || size > KVP_DATA_V2_MAX_FRAME || size > length - offset)
                return 0;
            if ((input[offset + 12] == 0x81 && input[offset + 13] == 0) ||
                (input[offset + 12] == 0x88 && input[offset + 13] == 0xa8)) return 0;
            request->frames[i].bytes = input + offset;
            request->frames[i].length = size;
            offset += size;
        }
        if (offset != length) return 0;
    } else if (count || body) return 0;
    request->operation = operation; request->count = count; request->body_bytes = body;
    request->event_handle = KvpV2Read64(input + 56);
    return 1;
}
void KvpDataV2WriteReplyLab(KvpIpcByte *output, KvpIpcU32 operation,
    KvpIpcU32 count, KvpIpcU32 body_bytes)
{
    output[0] = 'K'; output[1] = 'V'; output[2] = 'R'; output[3] = '2';
    output[4] = 2; output[5] = 0; output[6] = (KvpIpcByte)operation; output[7] = 0;
    KvpV2Write32(output + 8, count); KvpV2Write32(output + 12, body_bytes);
}
