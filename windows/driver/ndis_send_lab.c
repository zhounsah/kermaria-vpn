/* LAB_ONLY. No consumer/IPC or operational datapath is implemented. */
#include "ndis_send_lab.h"
NDIS_STATUS KvpNdisEnqueueSingleNbl(KVP_NDIS_QUEUE *queue, PNET_BUFFER_LIST list, int ready)
{
    PNET_BUFFER buffer;
    if (!ready) return NDIS_STATUS_PAUSED;
    if (queue == NULL || list == NULL) return NDIS_STATUS_INVALID_DATA;
    buffer = NET_BUFFER_LIST_FIRST_NB(list);
    if (buffer == NULL || NET_BUFFER_NEXT_NB(buffer) != NULL) return NDIS_STATUS_NOT_SUPPORTED;
    return KvpNdisQueuePushNetBuffer(queue, buffer);
}
