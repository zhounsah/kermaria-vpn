#include "ipc_frame.h"
#include "frame_queue.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    uint8_t bytes[KVP_IPC_HEADER_SIZE + KVP_FRAME_MAX + 1] = {0};
    uint8_t binding[16] = {1};
    kvp_ipc_frame result;
    size_t i;
    memcpy(bytes, "KVP1", 4); bytes[4] = 1; bytes[5] = 1;
    bytes[8] = 1; bytes[24] = KVP_FRAME_MIN;
    memset(bytes + KVP_IPC_HEADER_SIZE, 0x42, KVP_FRAME_MIN);
    assert(kvp_ipc_parse_frame(bytes, KVP_IPC_HEADER_SIZE + KVP_FRAME_MIN, &result));
    assert(result.instance[0] == 1 && result.frame_length == KVP_FRAME_MIN);
    assert(kvp_ipc_parse_bound_frame(bytes, KVP_IPC_HEADER_SIZE + KVP_FRAME_MIN, binding, &result));
    binding[15] = 1;
    assert(!kvp_ipc_parse_bound_frame(bytes, KVP_IPC_HEADER_SIZE + KVP_FRAME_MIN, binding, &result));
    assert(result.frame == NULL && result.frame_length == 0);
    binding[15] = 0;
    assert(!kvp_ipc_parse_bound_frame(bytes, KVP_IPC_HEADER_SIZE + KVP_FRAME_MIN, NULL, &result));
    assert(!kvp_ipc_parse_bound_frame(bytes, KVP_IPC_HEADER_SIZE + KVP_FRAME_MIN, binding, NULL));
    for (i = 0; i < KVP_IPC_HEADER_SIZE + KVP_FRAME_MIN; ++i)
        assert(!kvp_ipc_parse_frame(bytes, i, &result));
    assert(!kvp_ipc_parse_frame(bytes, KVP_IPC_HEADER_SIZE + KVP_FRAME_MIN + 1, &result));
    bytes[7] = 1; assert(!kvp_ipc_parse_frame(bytes, KVP_IPC_HEADER_SIZE + KVP_FRAME_MIN, &result)); bytes[7] = 0;
    bytes[8] = 0; assert(!kvp_ipc_parse_frame(bytes, KVP_IPC_HEADER_SIZE + KVP_FRAME_MIN, &result)); bytes[8] = 1;
    bytes[27] = 255; assert(!kvp_ipc_parse_frame(bytes, KVP_IPC_HEADER_SIZE + KVP_FRAME_MIN, &result));
    assert(result.frame == NULL && result.frame_length == 0);
    assert(!kvp_ipc_parse_frame(NULL, 0, &result));
    assert(!kvp_ipc_parse_frame(bytes, sizeof(bytes), NULL));
    puts("LAB_ONLY: validation des trames IPC testée");
    return 0;
}
