#ifndef KVP_NDIS_SEND_LAB_H
#define KVP_NDIS_SEND_LAB_H
#include "ndis_queue_lab.h"
/* Marks the entire chain paused; the caller still owns and completes it. */
VOID KvpNdisRejectSendChain(PNET_BUFFER_LIST lists);
/* Caller owns the NBL and guarantees lifetime of queue and adapter. */
NDIS_STATUS KvpNdisEnqueueSingleNbl(KVP_NDIS_QUEUE *queue, PNET_BUFFER_LIST list, int ready);
#endif
