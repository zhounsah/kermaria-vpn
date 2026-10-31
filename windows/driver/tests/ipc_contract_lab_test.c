#include "../kvp_ipc_contract_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    uint8_t message[KVP_IPC_HEADER_SIZE + KVP_IPC_MAX_FRAME + 1] = {0};
    KvpIpcBindingLab binding = {{0}, {0}, 1};
    KvpIpcRequestLab result;
    size_t i;
    memcpy(message, "KVK1", 4); message[4] = 1; message[5] = KVP_IPC_TX_PULL;
    binding.instance[0] = message[8] = 1;
    binding.organization[0] = message[24] = 2;
    message[40] = 1;
    assert(KvpIpcParseLab(message, 56, &binding, &result) && result.frame == NULL && result.frame_length == 0);
    for (i = 0; i < 56; ++i) assert(!KvpIpcParseLab(message, i, &binding, &result));
    assert(!KvpIpcParseLab(message, 57, &binding, &result));
    message[5] = KVP_IPC_RX_PUSH; message[48] = 60;
    assert(KvpIpcParseLab(message, 116, &binding, &result) && result.frame == message + 56 && result.frame_length == 60);
    message[48] = 0xee; message[49] = 0x05;
    assert(KvpIpcParseLab(message, 56 + 1518, &binding, &result));
    message[48] = 0xef;
    assert(!KvpIpcParseLab(message, 56 + 1519, &binding, &result));
    message[48] = 59; message[49] = 0;
    assert(!KvpIpcParseLab(message, 115, &binding, &result));
    message[5] = KVP_IPC_TX_PULL; message[48] = 0;
    for (i = 0; i < 56; ++i) {
        if (i >= 48 && i < 52) continue;
        message[i] ^= 0x80;
        assert(!KvpIpcParseLab(message, 56, &binding, &result));
        assert(result.frame == NULL && result.frame_length == 0 && result.operation == 0);
        message[i] ^= 0x80;
    }
    assert(!KvpIpcParseLab(NULL, 0, &binding, &result));
    assert(!KvpIpcParseLab(message, 56, NULL, &result));
    assert(!KvpIpcParseLab(message, 56, &binding, NULL));
    binding.generation = 2;
    assert(!KvpIpcParseLab(message, 56, &binding, &result));
    puts("OK: bounded IPC contract, binding, malformed inputs and generation (no kernel)");
    return 0;
}
