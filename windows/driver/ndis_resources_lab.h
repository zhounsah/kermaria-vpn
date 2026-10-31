#ifndef KVP_NDIS_RESOURCES_LAB_H
#define KVP_NDIS_RESOURCES_LAB_H
#include "ndis_oid_lab.h"
#include "ndis_queue_lab.h"
#include "ndis_lifecycle_lab.h"
typedef struct _KVP_ADAPTER_RESOURCES {
    KVP_OID_STATE oid;
    KVP_LIFECYCLE lifecycle;
    KVP_NDIS_QUEUE *tx;
    KVP_NDIS_QUEUE *rx;
    NDIS_HANDLE rx_nbl_pool;
    int initialized;
} KVP_ADAPTER_RESOURCES;
NDIS_STATUS KvpResourcesInitialize(KVP_ADAPTER_RESOURCES *resources, NDIS_HANDLE adapter);
/* All callback and queue users must be quiesced before destruction. */
VOID KvpResourcesDestroy(KVP_ADAPTER_RESOURCES *resources);
#endif
