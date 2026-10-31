#ifndef KVP_LAB_IPC_FRAME_H
#define KVP_LAB_IPC_FRAME_H
#include <stddef.h>
#include <stdint.h>

/* LAB_ONLY wire parser. An OS handle must be bound to the requested instance
 * by an independently authenticated, authorized endpoint before using it. */
#define KVP_IPC_HEADER_SIZE 28u
typedef struct {
    uint8_t operation;
    uint8_t instance[16];
    const uint8_t *frame;
    size_t frame_length;
} kvp_ipc_frame;
int kvp_ipc_parse_frame(const uint8_t *bytes, size_t length, kvp_ipc_frame *result);
/* The caller supplies a trusted, independently authorized handle binding.
 * This checks association only; it does not authenticate the caller. */
int kvp_ipc_parse_bound_frame(const uint8_t *bytes, size_t length,
                              const uint8_t bound_instance[16], kvp_ipc_frame *result);
#endif
