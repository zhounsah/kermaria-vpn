/* LAB_ONLY. No consumer/IPC or operational datapath is implemented. */
#include "ndis_send_lab.h"
VOID KvpNdisRejectSendChain(PNET_BUFFER_LIST lists)
{
    PNET_BUFFER_LIST entry;
    for (entry = lists; entry != NULL; entry = NET_BUFFER_LIST_NEXT_NBL(entry))
        NET_BUFFER_LIST_STATUS(entry) = NDIS_STATUS_PAUSED;
}

NDIS_STATUS KvpNdisEnqueueSingleNbl(KVP_NDIS_QUEUE *queue, PNET_BUFFER_LIST list, int ready)
{
    PNET_BUFFER buffer;
    if (!ready) return NDIS_STATUS_PAUSED;
    if (queue == NULL || list == NULL) return NDIS_STATUS_INVALID_DATA;
    /* Do not silently discard the rest of a caller-supplied NBL chain. */
    if (NET_BUFFER_LIST_NEXT_NBL(list) != NULL) return NDIS_STATUS_NOT_SUPPORTED;
    buffer = NET_BUFFER_LIST_FIRST_NB(list);
    if (buffer == NULL || NET_BUFFER_NEXT_NB(buffer) != NULL) return NDIS_STATUS_NOT_SUPPORTED;
    /* Preserve NBL metadata for the access-mode/OOB policy before copying. */
    return KvpNdisQueuePushNbl(queue, list);
}
