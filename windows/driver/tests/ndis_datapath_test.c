#include "ndis_datapath_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static KVP_LIFECYCLE *during_receive;
static int indications;
NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE adapter, NDIS_HANDLE pool, const UCHAR *frame, ULONG length) {
    assert(adapter && pool && frame && length == 60);
    ++indications;
    if (during_receive) assert(KvpLifecyclePause(during_receive) == NDIS_STATUS_PENDING);
    return NDIS_STATUS_SUCCESS;
}
int main(void) {
    KVP_LIFECYCLE lifecycle;
    KVP_OID_STATE oid;
    UCHAR mac[6] = {2,0,0,0,0,1}, frame[60] = {0};
    ULONG filter = NDIS_PACKET_TYPE_DIRECTED;
    UINT read, needed;
    int adapter, pool, ready = -1;
    KvpLifecycleInitialize(&lifecycle); KvpOidStateInitialize(&oid);
    assert(KvpOidConfigureIdentity(&oid, mac, 1500) == NDIS_STATUS_SUCCESS);
    memcpy(frame, mac, sizeof(mac));
    assert(KvpDatapathReceive(&lifecycle, &oid, &adapter, &pool, mac, frame, 60, &ready) == NDIS_STATUS_PAUSED);
    assert(!ready && !indications);
    assert(KvpLifecycleRestart(&lifecycle) == NDIS_STATUS_SUCCESS);
    assert(KvpDatapathReceive(&lifecycle, &oid, &adapter, &pool, mac, frame, 59, &ready) == NDIS_STATUS_INVALID_LENGTH);
    assert(KvpDatapathReceive(&lifecycle, &oid, &adapter, &pool, mac, frame, 60, &ready) == NDIS_STATUS_NOT_ACCEPTED);
    assert(!indications);
    assert(KvpOidSet(&oid, OID_GEN_CURRENT_PACKET_FILTER, &filter, sizeof(filter), &read, &needed) == NDIS_STATUS_SUCCESS);
    frame[5] = 2;
    assert(KvpDatapathReceive(&lifecycle, &oid, &adapter, &pool, mac, frame, 60, &ready) == NDIS_STATUS_NOT_ACCEPTED);
    frame[5] = 1; during_receive = &lifecycle;
    assert(KvpDatapathReceive(&lifecycle, &oid, &adapter, &pool, mac, frame, 60, &ready) == NDIS_STATUS_SUCCESS);
    assert(ready && indications == 1);
    assert(KvpDatapathReceive(&lifecycle, &oid, &adapter, &pool, mac, frame, 60, &ready) == NDIS_STATUS_PAUSED);
    assert(!ready && indications == 1);
    assert(KvpLifecycleHalt(&lifecycle) == NDIS_STATUS_FAILURE);
    assert(KvpLifecycleAcknowledgePause(&lifecycle) == NDIS_STATUS_SUCCESS);
    assert(KvpLifecycleHalt(&lifecycle) == NDIS_STATUS_SUCCESS);
    KvpOidStateDestroy(&oid); KvpLifecycleDestroy(&lifecycle);
    puts("LAB_ONLY: filtrage RX et pause simulés"); return 0;
}
