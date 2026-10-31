#include "frame_queue.h"
#include <string.h>

void kvp_queue_init(kvp_frame_queue *queue) {
    if (queue != NULL) memset(queue, 0, sizeof(*queue));
}

kvp_queue_result kvp_queue_push(kvp_frame_queue *queue, const uint8_t *frame, size_t length) {
    size_t index;
    kvp_frame_slot *slot;
    if (queue == NULL || frame == NULL || length < KVP_FRAME_MIN || length > KVP_FRAME_MAX)
        return KVP_QUEUE_INVALID;
    if (queue->head >= KVP_QUEUE_CAPACITY || queue->count > KVP_QUEUE_CAPACITY)
        return KVP_QUEUE_INVALID;
    if (queue->count == KVP_QUEUE_CAPACITY) return KVP_QUEUE_FULL;
    index = (queue->head + queue->count) % KVP_QUEUE_CAPACITY;
    slot = &queue->slots[index];
    memcpy(slot->data, frame, length);
    slot->length = length;
    queue->count++;
    return KVP_QUEUE_OK;
}

kvp_queue_result kvp_queue_pop(kvp_frame_queue *queue, uint8_t *output, size_t capacity,
                               size_t *output_length) {
    kvp_frame_slot *slot;
    if (queue == NULL || output == NULL || output_length == NULL) return KVP_QUEUE_INVALID;
    if (queue->head >= KVP_QUEUE_CAPACITY || queue->count > KVP_QUEUE_CAPACITY)
        return KVP_QUEUE_INVALID;
    *output_length = 0;
    if (queue->count == 0) return KVP_QUEUE_EMPTY;
    slot = &queue->slots[queue->head];
    if (slot->length < KVP_FRAME_MIN || slot->length > KVP_FRAME_MAX) return KVP_QUEUE_INVALID;
    *output_length = slot->length;
    if (capacity < slot->length) return KVP_QUEUE_BUFFER_TOO_SMALL;
    memcpy(output, slot->data, slot->length);
    memset(slot, 0, sizeof(*slot));
    queue->head = (queue->head + 1u) % KVP_QUEUE_CAPACITY;
    queue->count--;
    return KVP_QUEUE_OK;
}

void kvp_queue_clear(kvp_frame_queue *queue) {
    if (queue != NULL) memset(queue, 0, sizeof(*queue));
}
