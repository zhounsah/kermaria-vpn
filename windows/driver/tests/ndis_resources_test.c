#include "ndis_resources_lab.h"
#include <assert.h>
#include <stdio.h>
int kvp_test_alloc_fail_after = -1;
static int pool_fail;
static int live_pools;
NDIS_HANDLE NdisAllocateNetBufferListPool(NDIS_HANDLE handle, const NET_BUFFER_LIST_POOL_PARAMETERS *p) {
    void *pool;
    assert(handle != NULL && p != NULL);
    assert(p->Header.Type == NDIS_OBJECT_TYPE_DEFAULT);
    assert(p->Header.Revision == NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1);
    assert(p->Header.Size == NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1);
    assert(p->ProtocolId == NDIS_PROTOCOL_ID_DEFAULT && p->fAllocateNetBuffer == 1);
    assert(p->DataSize == 0 && p->ContextSize == 0 && p->PoolTag != 0);
    if (pool_fail) return NULL;
    pool = malloc(1);
    assert(pool != NULL);
    ++live_pools;
    return pool;
}
void NdisFreeNetBufferListPool(NDIS_HANDLE pool) {
    assert(pool != NULL && live_pools > 0);
    --live_pools;
    free(pool);
}
int main(void) {
    KVP_ADAPTER_RESOURCES a, b;
    int handle_a, handle_b;
    assert(KvpResourcesInitialize(NULL, &handle_a) == NDIS_STATUS_INVALID_DATA);
    assert(KvpResourcesInitialize(&a, NULL) == NDIS_STATUS_INVALID_DATA);
    kvp_test_alloc_fail_after = 0;
    assert(KvpResourcesInitialize(&a, &handle_a) == NDIS_STATUS_RESOURCES);
    assert(a.tx == NULL && a.rx == NULL && !a.initialized);
    kvp_test_alloc_fail_after = 1;
    assert(KvpResourcesInitialize(&a, &handle_a) == NDIS_STATUS_RESOURCES);
    assert(a.tx == NULL && a.rx == NULL && !a.initialized);
    kvp_test_alloc_fail_after = -1;
    pool_fail = 1;
    assert(KvpResourcesInitialize(&a, &handle_a) == NDIS_STATUS_RESOURCES);
    assert(a.tx == NULL && a.rx == NULL && a.rx_nbl_pool == NULL && !a.initialized && live_pools == 0);
    pool_fail = 0;
    assert(KvpResourcesInitialize(&a, &handle_a) == NDIS_STATUS_SUCCESS);
    assert(KvpResourcesInitialize(&b, &handle_b) == NDIS_STATUS_SUCCESS);
    assert(a.tx != a.rx && b.tx != b.rx && a.tx != b.tx && a.rx != b.rx);
    assert(a.rx_nbl_pool != NULL && b.rx_nbl_pool != NULL && a.rx_nbl_pool != b.rx_nbl_pool && live_pools == 2);
    assert(a.oid.packet_filter == 0 && b.oid.packet_filter == 0);
    KvpResourcesDestroy(&a); KvpResourcesDestroy(&a);
    assert(a.tx == NULL && a.rx == NULL && a.rx_nbl_pool == NULL && !a.initialized);
    assert(b.tx != NULL && b.rx != NULL && b.rx_nbl_pool != NULL && live_pools == 1);
    KvpResourcesDestroy(&b);
    assert(live_pools == 0);
    puts("LAB_ONLY: ressources d'instances simulées testées");
    return 0;
}
