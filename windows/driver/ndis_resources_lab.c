/* LAB_ONLY: no NDIS attributes, synchronization of halt, or receive path. */
#include "ndis_resources_lab.h"

NDIS_STATUS KvpResourcesInitialize(KVP_ADAPTER_RESOURCES *resources)
{
    if (resources == NULL) return NDIS_STATUS_INVALID_DATA;
    NdisZeroMemory(resources, sizeof(*resources));
    KvpOidStateInitialize(&resources->oid);
    KvpLifecycleInitialize(&resources->lifecycle);
    resources->initialized = 1;
    resources->tx = KvpNdisQueueCreate();
    if (resources->tx == NULL) { KvpResourcesDestroy(resources); return NDIS_STATUS_RESOURCES; }
    resources->rx = KvpNdisQueueCreate();
    if (resources->rx == NULL) { KvpResourcesDestroy(resources); return NDIS_STATUS_RESOURCES; }
    return NDIS_STATUS_SUCCESS;
}

VOID KvpResourcesDestroy(KVP_ADAPTER_RESOURCES *resources)
{
    if (resources == NULL || !resources->initialized) return;
    KvpNdisQueueDestroy(resources->rx);
    KvpNdisQueueDestroy(resources->tx);
    KvpOidStateDestroy(&resources->oid);
    KvpLifecycleDestroy(&resources->lifecycle);
    NdisZeroMemory(resources, sizeof(*resources));
}
