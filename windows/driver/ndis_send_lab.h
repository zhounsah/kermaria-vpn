#ifndef KVP_NDIS_SEND_LAB_H
#define KVP_NDIS_SEND_LAB_H
#include "ndis_queue_lab.h"
/* Caller owns the NBL and guarantees lifetime of queue and adapter. */
NDIS_STATUS KvpNdisEnqueueSingleNbl(KVP_NDIS_QUEUE *queue, PNET_BUFFER_LIST list, int ready);
#endif
