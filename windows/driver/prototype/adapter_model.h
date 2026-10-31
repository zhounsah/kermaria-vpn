#ifndef KVP_LAB_ADAPTER_MODEL_H
#define KVP_LAB_ADAPTER_MODEL_H

/* LAB_ONLY: single-threaded model, not kernel code and not an IPC endpoint.
 * The caller must serialize each instance and protect its storage. */
#include "frame_queue.h"

typedef enum { KVP_ADAPTER_PAUSED, KVP_ADAPTER_RUNNING, KVP_ADAPTER_HALTED } kvp_adapter_state;
typedef struct {
    kvp_adapter_state state;
    kvp_frame_queue tx;
    kvp_frame_queue rx;
} kvp_adapter_model;

void kvp_adapter_init(kvp_adapter_model *adapter);
int kvp_adapter_restart(kvp_adapter_model *adapter);
int kvp_adapter_pause(kvp_adapter_model *adapter);
void kvp_adapter_halt(kvp_adapter_model *adapter);
kvp_queue_result kvp_adapter_send(kvp_adapter_model *adapter, const uint8_t *frame, size_t length);
kvp_queue_result kvp_adapter_inject(kvp_adapter_model *adapter, const uint8_t *frame, size_t length);
kvp_queue_result kvp_adapter_take_tx(kvp_adapter_model *adapter, uint8_t *output, size_t capacity, size_t *length);
kvp_queue_result kvp_adapter_take_rx(kvp_adapter_model *adapter, uint8_t *output, size_t capacity, size_t *length);
#endif
