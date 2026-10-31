#include "ndis_oid_lab.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    KVP_OID_STATE a, b;
    UINT read, needed;
    ULONG filter = NDIS_PACKET_TYPE_DIRECTED | NDIS_PACKET_TYPE_BROADCAST;
    ULONG result = 0;
    ULONG bad = 0x80000000u, lookahead = 1501;
    UCHAR multicast[6] = {1, 0, 0, 0, 0, 1};
    UCHAR mac[6] = {2, 0, 0, 0, 0, 1}, broadcast[6] = {255,255,255,255,255,255};
    KvpOidStateInitialize(&a); KvpOidStateInitialize(&b);
    assert(KvpOidQuery(OID_GEN_MAXIMUM_TOTAL_SIZE, &result, 1, &read, &needed) == NDIS_STATUS_BUFFER_TOO_SHORT);
    assert(read == 0 && needed == sizeof(result));
    assert(KvpOidQuery(OID_GEN_MAXIMUM_TOTAL_SIZE, &result, sizeof(result), &read, &needed) == NDIS_STATUS_SUCCESS);
    assert(result == 1514 && read == sizeof(result));
    assert(KvpOidQuery(OID_GEN_MAXIMUM_TOTAL_SIZE, NULL, sizeof(result), &read, &needed) == NDIS_STATUS_INVALID_DATA);
    assert(KvpOidQuery(0xffffffffu, &result, sizeof(result), &read, &needed) == NDIS_STATUS_NOT_SUPPORTED);
    assert(a.packet_filter == 0 && b.packet_filter == 0);
    assert(KvpOidSet(&a, OID_GEN_CURRENT_PACKET_FILTER, &filter, 3, &read, &needed) == NDIS_STATUS_INVALID_LENGTH);
    assert(read == 0 && needed == sizeof(ULONG));
    assert(KvpOidSet(&a, OID_GEN_CURRENT_PACKET_FILTER, &bad, sizeof(bad), &read, &needed) == NDIS_STATUS_NOT_SUPPORTED);
    assert(a.packet_filter == 0);
    assert(KvpOidSet(&a, OID_GEN_CURRENT_PACKET_FILTER, &filter, sizeof(filter), &read, &needed) == NDIS_STATUS_SUCCESS);
    assert(read == sizeof(filter) && a.packet_filter == filter && b.packet_filter == 0);
    assert(KvpOidAcceptDestination(&a, mac, mac));
    assert(KvpOidAcceptDestination(&a, broadcast, mac));
    assert(!KvpOidAcceptDestination(&b, mac, mac));
    assert(!KvpOidAcceptDestination(&a, multicast, mac));
    assert(KvpOidSet(&a, OID_GEN_CURRENT_LOOKAHEAD, &lookahead, sizeof(lookahead), &read, &needed) == NDIS_STATUS_INVALID_DATA);
    assert(a.lookahead == 1500);
    assert(KvpOidSet(&a, OID_802_3_MULTICAST_LIST, multicast, 5, &read, &needed) == NDIS_STATUS_INVALID_LENGTH);
    assert(KvpOidSet(&a, OID_802_3_MULTICAST_LIST, multicast, 6, &read, &needed) == NDIS_STATUS_SUCCESS);
    assert(a.multicast_count == 1 && b.multicast_count == 0);
    filter |= NDIS_PACKET_TYPE_MULTICAST;
    assert(KvpOidSet(&a, OID_GEN_CURRENT_PACKET_FILTER, &filter, sizeof(filter), &read, &needed) == NDIS_STATUS_SUCCESS);
    assert(KvpOidAcceptDestination(&a, multicast, mac));
    assert(!KvpOidAcceptDestination(&b, multicast, mac));
    multicast[0] = 2;
    assert(KvpOidSet(&a, OID_802_3_MULTICAST_LIST, multicast, 6, &read, &needed) == NDIS_STATUS_INVALID_DATA);
    assert(a.multicast_count == 1 && a.multicast[0][0] == 1);
    assert(KvpOidSet(&a, OID_802_3_MULTICAST_LIST, NULL, 0, &read, &needed) == NDIS_STATUS_SUCCESS);
    assert(a.multicast_count == 0 && a.multicast[0][0] == 0);
    KvpOidStateDestroy(&a); KvpOidStateDestroy(&b);
    puts("LAB_ONLY: OID simulés validés");
    return 0;
}
