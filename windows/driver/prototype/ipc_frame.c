#include "ipc_frame.h"
#include "frame_queue.h"
#include <string.h>

/* Little-endian, byte-wise decoding avoids alignment and struct ABI issues.
 * Header: magic KVP1, version 1, opcode 1 (frame), two zero reserved bytes,
 * 16-byte instance, 32-bit frame length. Exact length required. */
int kvp_ipc_parse_frame(const uint8_t *bytes, size_t length, kvp_ipc_frame *result) {
    uint32_t n;
    size_t i;
    unsigned nonzero = 0;
    if (result == NULL) return 0;
    memset(result, 0, sizeof(*result));
    if (bytes == NULL || length < KVP_IPC_HEADER_SIZE) return 0;
    if (memcmp(bytes, "KVP1", 4) != 0 || bytes[4] != 1 || bytes[5] != 1 ||
        bytes[6] != 0 || bytes[7] != 0) return 0;
    for (i = 8; i < 24; ++i) nonzero |= bytes[i];
    if (nonzero == 0) return 0;
    n = (uint32_t)bytes[24] | ((uint32_t)bytes[25] << 8) |
        ((uint32_t)bytes[26] << 16) | ((uint32_t)bytes[27] << 24);
    if (n < KVP_FRAME_MIN || n > KVP_FRAME_MAX ||
        length - KVP_IPC_HEADER_SIZE != (size_t)n) return 0;
    result->operation = bytes[5];
    memcpy(result->instance, bytes + 8, sizeof(result->instance));
    result->frame = bytes + KVP_IPC_HEADER_SIZE;
    result->frame_length = n;
    return 1;
}

int kvp_ipc_parse_bound_frame(const uint8_t *bytes, size_t length,
                              const uint8_t bound_instance[16], kvp_ipc_frame *result) {
    kvp_ipc_frame parsed;
    if (result == NULL) return 0;
    memset(result, 0, sizeof(*result));
    if (bound_instance == NULL || !kvp_ipc_parse_frame(bytes, length, &parsed) ||
        memcmp(parsed.instance, bound_instance, sizeof(parsed.instance)) != 0) return 0;
    *result = parsed;
    return 1;
}
