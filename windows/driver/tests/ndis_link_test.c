#include "ndis_link_lab.h"
#include <assert.h>
#include <stdio.h>
static int irql, indications;
static int adapter;
int KeGetCurrentIrql(void) { return irql; }
void NdisMIndicateStatusEx(NDIS_HANDLE handle, NDIS_STATUS_INDICATION *status)
{
    NDIS_LINK_STATE *link;
    assert(handle == &adapter && status && status->SourceHandle == handle);
    assert(status->Header.Type == NDIS_OBJECT_TYPE_STATUS_INDICATION &&
        status->Header.Revision == NDIS_STATUS_INDICATION_REVISION_1 &&
        status->Header.Size == NDIS_SIZEOF_STATUS_INDICATION_REVISION_1);
    assert(status->PortNumber == 0 && status->StatusCode == NDIS_STATUS_LINK_STATE &&
        status->Flags == 0 && status->DestinationHandle == NULL && status->RequestId == NULL &&
        status->StatusBufferSize == sizeof(NDIS_LINK_STATE));
    link = (NDIS_LINK_STATE *)status->StatusBuffer;
    assert(link && link->Header.Type == NDIS_OBJECT_TYPE_DEFAULT &&
        link->Header.Revision == NDIS_LINK_STATE_REVISION_1 &&
        link->Header.Size == NDIS_SIZEOF_LINK_STATE_REVISION_1 &&
        link->PauseFunctions == NdisPauseFunctionsUnsupported && link->AutoNegotiationFlags == 0);
    if (++indications == 1)
        assert(link->MediaConnectState == MediaConnectStateConnected &&
            link->MediaDuplexState == MediaDuplexStateFull &&
            link->XmitLinkSpeed == 1000000000ULL && link->RcvLinkSpeed == 1000000000ULL);
    else
        assert(link->MediaConnectState == MediaConnectStateDisconnected &&
            link->MediaDuplexState == MediaDuplexStateUnknown &&
            link->XmitLinkSpeed == 0 && link->RcvLinkSpeed == 0);
}
int main(void)
{
    assert(KvpNdisIndicateLinkStateLab(NULL, 0) == NDIS_STATUS_INVALID_DATA);
    assert(KvpNdisIndicateLinkStateLab(&adapter, 2) == NDIS_STATUS_INVALID_DATA);
    irql = 3;
    assert(KvpNdisIndicateLinkStateLab(&adapter, 1) == NDIS_STATUS_INVALID_DATA && indications == 0);
    irql = 0;
    assert(KvpNdisIndicateLinkStateLab(&adapter, 1) == NDIS_STATUS_SUCCESS);
    assert(KvpNdisIndicateLinkStateLab(&adapter, 0) == NDIS_STATUS_SUCCESS && indications == 2);
    puts("LAB_ONLY: NDIS link-state indication contents with stubs; no adapter connected");
    return 0;
}
