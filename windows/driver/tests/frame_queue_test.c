#include "frame_queue.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    kvp_frame_queue tx, rx;
    uint8_t frame[KVP_FRAME_MAX], output[KVP_FRAME_MAX];
    size_t length, i;
    kvp_queue_init(&tx);
    kvp_queue_init(&rx);
    memset(frame, 0x5a, sizeof(frame));
    assert(kvp_queue_push(&tx, frame, 59) == KVP_QUEUE_INVALID);
    assert(kvp_queue_push(&tx, frame, KVP_FRAME_MAX + 1) == KVP_QUEUE_INVALID);
    assert(kvp_queue_push(NULL, frame, 60) == KVP_QUEUE_INVALID);
    assert(kvp_queue_pop(&rx, output, sizeof(output), &length) == KVP_QUEUE_EMPTY);
    for (i = 0; i < KVP_QUEUE_CAPACITY; ++i) {
        frame[0] = (uint8_t)i;
        assert(kvp_queue_push(&tx, frame, 60) == KVP_QUEUE_OK);
    }
    assert(kvp_queue_push(&tx, frame, 60) == KVP_QUEUE_FULL);
    assert(kvp_queue_pop(&tx, output, 59, &length) == KVP_QUEUE_BUFFER_TOO_SMALL);
    assert(length == 60 && tx.count == KVP_QUEUE_CAPACITY);
    for (i = 0; i < KVP_QUEUE_CAPACITY; ++i) {
        assert(kvp_queue_pop(&tx, output, sizeof(output), &length) == KVP_QUEUE_OK);
        assert(length == 60 && output[0] == i);
        assert(kvp_queue_push(&rx, output, length) == KVP_QUEUE_OK);
    }
    assert(tx.count == 0 && rx.count == KVP_QUEUE_CAPACITY);
    assert(kvp_queue_push(&tx, frame, KVP_FRAME_MAX) == KVP_QUEUE_OK);
    assert(kvp_queue_pop(&tx, output, sizeof(output), &length) == KVP_QUEUE_OK);
    assert(length == KVP_FRAME_MAX && memcmp(frame, output, length) == 0);
    for (i = 0; i < KVP_QUEUE_CAPACITY * 3u; ++i) {
        frame[0] = (uint8_t)i;
        assert(kvp_queue_push(&tx, frame, 60) == KVP_QUEUE_OK);
        assert(kvp_queue_pop(&tx, output, sizeof(output), &length) == KVP_QUEUE_OK);
        assert(output[0] == i);
    }
    assert(kvp_queue_pop(&tx, NULL, 0, &length) == KVP_QUEUE_INVALID);
    tx.count = KVP_QUEUE_CAPACITY + 1u;
    assert(kvp_queue_push(&tx, frame, 60) == KVP_QUEUE_INVALID);
    kvp_queue_clear(&tx);
    kvp_queue_clear(&rx);
    assert(rx.count == 0 && rx.slots[0].data[0] == 0);
    puts("LAB_ONLY: tests de la file mémoire réussis");
    return 0;
}
