#include "ndis_attributes_lab.h"
#include "ndis_oid_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static unsigned calls;
static int fail_first;
static int empty_oids;
NDIS_OID *KvpOidSupportedList(ULONG *byte_length) {
    static NDIS_OID supported[] = { OID_GEN_CURRENT_PACKET_FILTER };
    *byte_length = empty_oids ? 0 : (ULONG)sizeof(supported);
    return empty_oids ? NULL : supported;
}
NDIS_STATUS NdisMSetMiniportAttributes(NDIS_HANDLE handle, PNDIS_MINIPORT_ADAPTER_ATTRIBUTES attributes) {
    KVP_STUB_HEADER *header = (KVP_STUB_HEADER *)attributes;
    assert(handle != NULL);
    ++calls;
    if (fail_first && calls == 1) return NDIS_STATUS_RESOURCES;
    if (header->Type == NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES) {
        NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES *g = (NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES *)attributes;
        assert(g->MtuSize == 1500 && g->MacAddressLength == 6 && g->CurrentMacAddress[0] == 0xAC);
        assert(g->MediaConnectState == MediaConnectStateDisconnected && g->SupportedOidListLength != 0);
    }
    return NDIS_STATUS_SUCCESS;
}
int main(void) {
    UCHAR mac[6] = {2,0,0,0,0,1};
    int handle, context;
    assert(KvpIsValidLabMac(mac, 6));
    assert(!KvpIsValidLabMac(mac, 5));
    assert(!KvpIsValidLabMac(NULL, 6));
    mac[0] = 3;
    assert(!KvpIsValidLabMac(mac, 6));
    mac[0] = 0;
    assert(KvpIsValidLabMac(mac, 6)); /* global unicast */
    memset(mac, 0, sizeof(mac));
    assert(!KvpIsValidLabMac(mac, 6));
    mac[0] = 0xAC; mac[5] = 1;
    assert(KvpIsValidLabMac(mac, 6));
    assert(KvpSetAdapterAttributes(&handle, &context, mac) == NDIS_STATUS_SUCCESS && calls == 2);
    calls = 0; mac[0] = 1;
    assert(KvpSetAdapterAttributes(&handle, &context, mac) == NDIS_STATUS_INVALID_DATA && calls == 0);
    mac[0] = 2; fail_first = 1;
    assert(KvpSetAdapterAttributes(&handle, &context, mac) == NDIS_STATUS_RESOURCES && calls == 1);
    calls = 0; fail_first = 0; empty_oids = 1;
    assert(KvpSetAdapterAttributes(&handle, &context, mac) == NDIS_STATUS_FAILURE && calls == 1);
    puts("LAB_ONLY: attributs simulés et refus MAC testés");
    return 0;
}
