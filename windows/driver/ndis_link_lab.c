/* LAB_ONLY: constructs an NDIS 6 link-state indication, without a caller. */
#include "ndis_link_lab.h"

NDIS_STATUS KvpNdisIndicateLinkStateLab(NDIS_HANDLE miniport, BOOLEAN connected)
{
    NDIS_LINK_STATE link;
    NDIS_STATUS_INDICATION indication;
    if (miniport == NULL || connected > 1 || KeGetCurrentIrql() > DISPATCH_LEVEL)
        return NDIS_STATUS_INVALID_DATA;
    NdisZeroMemory(&link, sizeof(link));
    link.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    link.Header.Revision = NDIS_LINK_STATE_REVISION_1;
    link.Header.Size = NDIS_SIZEOF_LINK_STATE_REVISION_1;
    link.MediaConnectState = connected ? MediaConnectStateConnected : MediaConnectStateDisconnected;
    link.MediaDuplexState = connected ? MediaDuplexStateFull : MediaDuplexStateUnknown;
    link.XmitLinkSpeed = connected ? 1000000000ULL : 0;
    link.RcvLinkSpeed = connected ? 1000000000ULL : 0;
    link.PauseFunctions = NdisPauseFunctionsUnsupported;
    NdisZeroMemory(&indication, sizeof(indication));
    indication.Header.Type = NDIS_OBJECT_TYPE_STATUS_INDICATION;
    indication.Header.Revision = NDIS_STATUS_INDICATION_REVISION_1;
    indication.Header.Size = NDIS_SIZEOF_STATUS_INDICATION_REVISION_1;
    indication.SourceHandle = miniport;
    indication.PortNumber = NDIS_DEFAULT_PORT_NUMBER;
    indication.StatusCode = NDIS_STATUS_LINK_STATE;
    indication.StatusBuffer = &link;
    indication.StatusBufferSize = sizeof(link);
    NdisMIndicateStatusEx(miniport, &indication);
    return NDIS_STATUS_SUCCESS;
}
