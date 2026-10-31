#include "ndis_attributes_lab.h"
#include <assert.h>
#include <stdio.h>
static unsigned calls;
static int fail_first;
NDIS_STATUS NdisMSetMiniportAttributes(NDIS_HANDLE handle, PNDIS_MINIPORT_ADAPTER_ATTRIBUTES attributes) {
    KVP_STUB_HEADER *header = (KVP_STUB_HEADER *)attributes;
    assert(handle != NULL);
    ++calls;
    if (fail_first && calls == 1) return NDIS_STATUS_RESOURCES;
    if (header->Type == NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES) {
        NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES *g = (NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES *)attributes;
        assert(g->MtuSize == 1500 && g->MacAddressLength == 6 && g->CurrentMacAddress[0] == 2);
        assert(g->MediaConnectState == MediaConnectStateDisconnected && g->SupportedOidListLength != 0);
    }
    return NDIS_STATUS_SUCCESS;
}
int main(void) {
    UCHAR mac[6] = {2,0,0,0,0,1};
    int handle, context;
    assert(KvpSetAdapterAttributes(&handle, &context, mac) == NDIS_STATUS_SUCCESS && calls == 2);
    calls = 0; mac[0] = 1;
    assert(KvpSetAdapterAttributes(&handle, &context, mac) == NDIS_STATUS_INVALID_DATA && calls == 0);
    mac[0] = 2; fail_first = 1;
    assert(KvpSetAdapterAttributes(&handle, &context, mac) == NDIS_STATUS_RESOURCES && calls == 1);
    puts("LAB_ONLY: attributs simulés et refus MAC testés");
    return 0;
}
