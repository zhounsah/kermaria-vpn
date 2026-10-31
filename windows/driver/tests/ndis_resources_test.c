#include "ndis_resources_lab.h"
#include <assert.h>
#include <stdio.h>
int kvp_test_alloc_fail_after = -1;
int main(void) {
    KVP_ADAPTER_RESOURCES a, b;
    assert(KvpResourcesInitialize(NULL) == NDIS_STATUS_INVALID_DATA);
    kvp_test_alloc_fail_after = 0;
    assert(KvpResourcesInitialize(&a) == NDIS_STATUS_RESOURCES);
    assert(a.tx == NULL && a.rx == NULL && !a.initialized);
    kvp_test_alloc_fail_after = 1;
    assert(KvpResourcesInitialize(&a) == NDIS_STATUS_RESOURCES);
    assert(a.tx == NULL && a.rx == NULL && !a.initialized);
    kvp_test_alloc_fail_after = -1;
    assert(KvpResourcesInitialize(&a) == NDIS_STATUS_SUCCESS);
    assert(KvpResourcesInitialize(&b) == NDIS_STATUS_SUCCESS);
    assert(a.tx != a.rx && b.tx != b.rx && a.tx != b.tx && a.rx != b.rx);
    assert(a.oid.packet_filter == 0 && b.oid.packet_filter == 0);
    KvpResourcesDestroy(&a); KvpResourcesDestroy(&a);
    assert(a.tx == NULL && a.rx == NULL && !a.initialized);
    assert(b.tx != NULL && b.rx != NULL);
    KvpResourcesDestroy(&b);
    puts("LAB_ONLY: ressources d'instances simulées testées");
    return 0;
}
