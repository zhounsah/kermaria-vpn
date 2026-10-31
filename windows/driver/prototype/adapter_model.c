#include "adapter_model.h"

void kvp_adapter_init(kvp_adapter_model *adapter) {
    if (adapter == NULL) return;
    kvp_queue_init(&adapter->tx);
    kvp_queue_init(&adapter->rx);
    adapter->state = KVP_ADAPTER_PAUSED;
}
int kvp_adapter_restart(kvp_adapter_model *adapter) {
    if (adapter == NULL || adapter->state != KVP_ADAPTER_PAUSED) return 0;
    adapter->state = KVP_ADAPTER_RUNNING;
    return 1;
}
int kvp_adapter_pause(kvp_adapter_model *adapter) {
    if (adapter == NULL || adapter->state != KVP_ADAPTER_RUNNING) return 0;
    adapter->state = KVP_ADAPTER_PAUSED;
    kvp_queue_clear(&adapter->tx);
    kvp_queue_clear(&adapter->rx);
    return 1;
}
void kvp_adapter_halt(kvp_adapter_model *adapter) {
    if (adapter == NULL) return;
    kvp_queue_clear(&adapter->tx);
    kvp_queue_clear(&adapter->rx);
    adapter->state = KVP_ADAPTER_HALTED;
}
kvp_queue_result kvp_adapter_send(kvp_adapter_model *adapter, const uint8_t *frame, size_t length) {
    if (adapter == NULL || adapter->state != KVP_ADAPTER_RUNNING) return KVP_QUEUE_INVALID;
    return kvp_queue_push(&adapter->tx, frame, length);
}
kvp_queue_result kvp_adapter_inject(kvp_adapter_model *adapter, const uint8_t *frame, size_t length) {
    if (adapter == NULL || adapter->state != KVP_ADAPTER_RUNNING) return KVP_QUEUE_INVALID;
    return kvp_queue_push(&adapter->rx, frame, length);
}
kvp_queue_result kvp_adapter_take_tx(kvp_adapter_model *adapter, uint8_t *output, size_t capacity, size_t *length) {
    if (adapter == NULL || adapter->state != KVP_ADAPTER_RUNNING) return KVP_QUEUE_INVALID;
    return kvp_queue_pop(&adapter->tx, output, capacity, length);
}
kvp_queue_result kvp_adapter_take_rx(kvp_adapter_model *adapter, uint8_t *output, size_t capacity, size_t *length) {
    if (adapter == NULL || adapter->state != KVP_ADAPTER_RUNNING) return KVP_QUEUE_INVALID;
    return kvp_queue_pop(&adapter->rx, output, capacity, length);
}
