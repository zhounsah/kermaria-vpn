#include "adapter_model.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    kvp_adapter_model a, b;
    uint8_t frame[KVP_FRAME_MIN], output[KVP_FRAME_MAX];
    size_t n = 0, i;
    memset(frame, 0x42, sizeof(frame));
    kvp_adapter_init(&a); kvp_adapter_init(&b);
    assert(kvp_adapter_send(&a, frame, sizeof(frame)) == KVP_QUEUE_INVALID);
    assert(kvp_adapter_restart(&a) && kvp_adapter_restart(&b));
    for (i = 0; i < KVP_QUEUE_CAPACITY; ++i)
        assert(kvp_adapter_send(&a, frame, sizeof(frame)) == KVP_QUEUE_OK);
    assert(kvp_adapter_send(&a, frame, sizeof(frame)) == KVP_QUEUE_FULL);
    assert(kvp_adapter_take_tx(&b, output, sizeof(output), &n) == KVP_QUEUE_EMPTY);
    assert(kvp_adapter_inject(&b, frame, sizeof(frame)) == KVP_QUEUE_OK);
    assert(kvp_adapter_take_rx(&a, output, sizeof(output), &n) == KVP_QUEUE_EMPTY);
    assert(kvp_adapter_take_rx(&b, output, sizeof(output), &n) == KVP_QUEUE_OK);
    assert(n == sizeof(frame) && memcmp(frame, output, n) == 0);
    assert(kvp_adapter_pause(&a));
    assert(kvp_adapter_restart(&a));
    assert(kvp_adapter_take_tx(&a, output, sizeof(output), &n) == KVP_QUEUE_EMPTY);
    kvp_adapter_halt(&a);
    assert(!kvp_adapter_restart(&a));
    assert(kvp_adapter_send(&a, frame, sizeof(frame)) == KVP_QUEUE_INVALID);
    assert(kvp_adapter_send(&b, frame, sizeof(frame)) == KVP_QUEUE_OK);
    kvp_adapter_halt(&b);
    puts("LAB_ONLY: modèle de deux adaptateurs testé");
    return 0;
}
