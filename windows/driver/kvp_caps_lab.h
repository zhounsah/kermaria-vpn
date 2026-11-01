#ifndef KVP_CAPS_LAB_H
#define KVP_CAPS_LAB_H
#include "kvp_ipc_contract_lab.h"
#define KVP_CAPS_REQUEST_SIZE 8u
#define KVP_CAPS_RESPONSE_SIZE 16u
/* LAB_ONLY. Returns 1 only after an exact request and sufficient output.
 * Input/output may alias (METHOD_BUFFERED). Caller sets IO status/length. */
int KvpCapsLab(const KvpIpcByte *input, KvpIpcSize input_length,
               KvpIpcByte *output, KvpIpcSize output_length);
#endif
