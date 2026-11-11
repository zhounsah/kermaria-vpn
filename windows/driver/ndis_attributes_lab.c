/* LAB_ONLY. Review against actual WDK and runtime NDIS required. */
#include "ndis_attributes_lab.h"
#include "ndis_oid_lab.h"

int KvpIsValidLabMac(const UCHAR *mac, UINT length)
{
    UCHAR nonzero = 0;
    UINT i;
    if (mac == NULL || length != 6 || (mac[0] & 1u) != 0u) return 0;
    for (i = 0; i < 6; ++i) nonzero = (UCHAR)(nonzero | mac[i]);
    return nonzero != 0;
}

NDIS_STATUS KvpSetAdapterAttributes(NDIS_HANDLE handle, NDIS_HANDLE context, const UCHAR mac[6])
{
    NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES registration;
    NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES general;
    NDIS_STATUS status;
    if (handle == NULL || context == NULL || !KvpIsValidLabMac(mac, 6))
        return NDIS_STATUS_INVALID_DATA;
    NdisZeroMemory(&registration, sizeof(registration));
    registration.Header.Type = NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES;
    registration.Header.Revision = NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES_REVISION_1;
    registration.Header.Size = NDIS_SIZEOF_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES_REVISION_1;
    registration.MiniportAdapterContext = context;
    registration.InterfaceType = NdisInterfaceInternal;
    status = NdisMSetMiniportAttributes(handle, (PNDIS_MINIPORT_ADAPTER_ATTRIBUTES)&registration);
    if (status != NDIS_STATUS_SUCCESS) return status;

    NdisZeroMemory(&general, sizeof(general));
    general.Header.Type = NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES;
    general.Header.Revision = NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES_REVISION_1;
    general.Header.Size = NDIS_SIZEOF_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES_REVISION_1;
    general.MediaType = NdisMedium802_3;
    general.PhysicalMediumType = NdisPhysicalMediumUnspecified;
    general.MtuSize = 1500;
    general.MaxXmitLinkSpeed = 1000000000ULL;
    general.XmitLinkSpeed = 0;
    general.MaxRcvLinkSpeed = 1000000000ULL;
    general.RcvLinkSpeed = 0;
    general.MediaConnectState = MediaConnectStateDisconnected;
    general.MediaDuplexState = MediaDuplexStateUnknown;
    general.LookaheadSize = 1500;
    general.SupportedPacketFilters = NDIS_PACKET_TYPE_DIRECTED | NDIS_PACKET_TYPE_MULTICAST |
        NDIS_PACKET_TYPE_ALL_MULTICAST | NDIS_PACKET_TYPE_BROADCAST | NDIS_PACKET_TYPE_PROMISCUOUS;
    general.MaxMulticastListSize = 32;
    general.MacAddressLength = 6;
    NdisMoveMemory(general.PermanentMacAddress, mac, 6);
    NdisMoveMemory(general.CurrentMacAddress, mac, 6);
    general.AccessType = NET_IF_ACCESS_BROADCAST;
    general.DirectionType = NET_IF_DIRECTION_SENDRECEIVE;
    general.ConnectionType = NET_IF_CONNECTION_DEDICATED;
    general.IfType = IF_TYPE_ETHERNET_CSMACD;
    general.IfConnectorPresent = 0;
    general.SupportedOidList = KvpOidSupportedList(&general.SupportedOidListLength);
    if (general.SupportedOidList == NULL || general.SupportedOidListLength == 0)
        return NDIS_STATUS_FAILURE;
    return NdisMSetMiniportAttributes(handle, (PNDIS_MINIPORT_ADAPTER_ATTRIBUTES)&general);
}
