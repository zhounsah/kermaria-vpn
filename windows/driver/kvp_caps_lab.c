#include "kvp_caps_lab.h"
int KvpCapsLab(const KvpIpcByte *input, KvpIpcSize input_length,
               KvpIpcByte *output, KvpIpcSize output_length)
{
    static const KvpIpcByte request[KVP_CAPS_REQUEST_SIZE] = {'K','V','Q','1',1,0,0,0};
    static const KvpIpcByte response[KVP_CAPS_RESPONSE_SIZE] = {'K','V','C','1',1,0,0,0,0,0,0,0,0,0,0,0};
    KvpIpcSize i;
    if (input == NULL || output == NULL || input_length != KVP_CAPS_REQUEST_SIZE ||
        output_length < KVP_CAPS_RESPONSE_SIZE) return 0;
    for (i = 0; i < KVP_CAPS_REQUEST_SIZE; ++i) if (input[i] != request[i]) return 0;
    for (i = 0; i < KVP_CAPS_RESPONSE_SIZE; ++i) output[i] = response[i];
    return 1;
}
