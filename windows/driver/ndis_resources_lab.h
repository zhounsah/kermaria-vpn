#ifndef KVP_NDIS_RESOURCES_LAB_H
#define KVP_NDIS_RESOURCES_LAB_H
#include "ndis_oid_lab.h"
#include "ndis_queue_lab.h"
#include "ndis_lifecycle_lab.h"
#if defined(KVP_DATA_V2) && KVP_DATA_V2
struct _KVP_RX_BATCH_POOL_LAB;
#endif
typedef struct _KVP_ADAPTER_RESOURCES {
    KVP_OID_STATE oid;
    KVP_LIFECYCLE lifecycle;
    KVP_NDIS_QUEUE *tx;
    KVP_NDIS_QUEUE *rx;
    NDIS_HANDLE rx_nbl_pool;
#if defined(KVP_DATA_V2) && KVP_DATA_V2
    struct _KVP_RX_BATCH_POOL_LAB *rx_batch_pool;
#endif
    int initialized;
} KVP_ADAPTER_RESOURCES;
NDIS_STATUS KvpResourcesInitialize(KVP_ADAPTER_RESOURCES *resources, NDIS_HANDLE adapter);
/* All callback and queue users must be quiesced before destruction. */
VOID KvpResourcesDestroy(KVP_ADAPTER_RESOURCES *resources);
#endif
