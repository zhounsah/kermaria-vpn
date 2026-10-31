#include "ndis_lifecycle_lab.h"
#include <assert.h>
#include <stdio.h>
int main(void) {
    KVP_LIFECYCLE s;
    KvpLifecycleInitialize(&s);
    assert(!KvpLifecycleAcquire(&s));
    assert(KvpLifecycleRestart(&s) == NDIS_STATUS_SUCCESS);
    assert(KvpLifecycleAcquire(&s) && KvpLifecycleAcquire(&s));
    assert(KvpLifecyclePause(&s) == NDIS_STATUS_PENDING);
    assert(!KvpLifecycleAcquire(&s) && KvpLifecycleHalt(&s) == NDIS_STATUS_FAILURE);
    assert(!KvpLifecycleRelease(&s));
    assert(KvpLifecycleRelease(&s));
    assert(!KvpLifecycleRelease(&s));
    assert(KvpLifecycleHalt(&s) == NDIS_STATUS_FAILURE);
    assert(KvpLifecycleRestart(&s) == NDIS_STATUS_FAILURE);
    assert(KvpLifecycleAcknowledgePause(&s) == NDIS_STATUS_SUCCESS);
    assert(KvpLifecycleAcknowledgePause(&s) == NDIS_STATUS_FAILURE);
    assert(KvpLifecycleRestart(&s) == NDIS_STATUS_SUCCESS);
    assert(KvpLifecyclePause(&s) == NDIS_STATUS_SUCCESS);
    assert(KvpLifecycleHalt(&s) == NDIS_STATUS_SUCCESS);
    assert(KvpLifecycleRestart(&s) == NDIS_STATUS_FAILURE);
    KvpLifecycleDestroy(&s);
    puts("LAB_ONLY: cycle NDIS simulé testé"); return 0;
}
