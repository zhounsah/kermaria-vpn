#ifndef KVP_LAB_FRAME_QUEUE_H
#define KVP_LAB_FRAME_QUEUE_H

/* LAB_ONLY: portable bounded FIFO model; not yet used by an NDIS driver. */
#include <stddef.h>
#include <stdint.h>

#define KVP_FRAME_MIN 60u
#define KVP_FRAME_MAX 1518u
#define KVP_QUEUE_CAPACITY 8u

typedef enum {
    KVP_QUEUE_OK = 0,
    KVP_QUEUE_INVALID,
    KVP_QUEUE_FULL,
    KVP_QUEUE_EMPTY,
    KVP_QUEUE_BUFFER_TOO_SMALL
} kvp_queue_result;

typedef struct {
    size_t length;
    uint8_t data[KVP_FRAME_MAX];
} kvp_frame_slot;

/* Caller serializes access and supplies buffers that do not alias the queue.
 * Never put this structure on a kernel stack. */
typedef struct {
    size_t head;
    size_t count;
    kvp_frame_slot slots[KVP_QUEUE_CAPACITY];
} kvp_frame_queue;

void kvp_queue_init(kvp_frame_queue *queue);
kvp_queue_result kvp_queue_push(kvp_frame_queue *queue, const uint8_t *frame, size_t length);
kvp_queue_result kvp_queue_pop(kvp_frame_queue *queue, uint8_t *output, size_t capacity,
                               size_t *output_length);
void kvp_queue_clear(kvp_frame_queue *queue);

#endif
