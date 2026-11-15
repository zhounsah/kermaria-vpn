/* LAB_ONLY: RX pool is allocated but no RX path is connected. */
#include "ndis_resources_lab.h"
#if defined(KVP_DATA_V2) && KVP_DATA_V2
#include "ndis_rx_batch_lab.h"
#endif
#define KVP_NBL_POOL_TAG 'nPvK'

NDIS_STATUS KvpResourcesInitialize(KVP_ADAPTER_RESOURCES *resources, NDIS_HANDLE adapter)
{
    NET_BUFFER_LIST_POOL_PARAMETERS pool_parameters;
    if (resources == NULL || adapter == NULL) return NDIS_STATUS_INVALID_DATA;
    NdisZeroMemory(resources, sizeof(*resources));
    KvpOidStateInitialize(&resources->oid);
    KvpLifecycleInitialize(&resources->lifecycle);
    resources->initialized = 1;
    resources->tx = KvpNdisQueueCreate();
    if (resources->tx == NULL) { KvpResourcesDestroy(resources); return NDIS_STATUS_RESOURCES; }
    resources->rx = KvpNdisQueueCreate();
    if (resources->rx == NULL) { KvpResourcesDestroy(resources); return NDIS_STATUS_RESOURCES; }
    NdisZeroMemory(&pool_parameters, sizeof(pool_parameters));
    pool_parameters.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    pool_parameters.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    pool_parameters.Header.Size = NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    pool_parameters.ProtocolId = NDIS_PROTOCOL_ID_DEFAULT;
    pool_parameters.fAllocateNetBuffer = 1;
    pool_parameters.PoolTag = KVP_NBL_POOL_TAG;
    /* DataSize remains zero: the caller of NdisAllocateNetBufferAndNetBufferList supplies an MDL. */
    resources->rx_nbl_pool = NdisAllocateNetBufferListPool(adapter, &pool_parameters);
    if (resources->rx_nbl_pool == NULL) { KvpResourcesDestroy(resources); return NDIS_STATUS_RESOURCES; }
#if defined(KVP_DATA_V2) && KVP_DATA_V2
    resources->rx_batch_pool = KvpRxBatchPoolCreate(adapter, resources->rx_nbl_pool);
    if (!resources->rx_batch_pool) { KvpResourcesDestroy(resources); return NDIS_STATUS_RESOURCES; }
#endif
    return NDIS_STATUS_SUCCESS;
}

VOID KvpResourcesDestroy(KVP_ADAPTER_RESOURCES *resources)
{
    if (resources == NULL || !resources->initialized) return;
#if defined(KVP_DATA_V2) && KVP_DATA_V2
    KvpRxBatchPoolDestroy(resources->rx_batch_pool);
#endif
    if (resources->rx_nbl_pool != NULL) NdisFreeNetBufferListPool(resources->rx_nbl_pool);
    KvpNdisQueueDestroy(resources->rx);
    KvpNdisQueueDestroy(resources->tx);
    KvpOidStateDestroy(&resources->oid);
    KvpLifecycleDestroy(&resources->lifecycle);
    NdisZeroMemory(resources, sizeof(*resources));
}
