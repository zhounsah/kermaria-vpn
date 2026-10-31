/* LAB_ONLY. This subset does not satisfy mandatory NDIS OIDs. */
#include "ndis_oid_lab.h"

#define KVP_SUPPORTED_FILTERS (NDIS_PACKET_TYPE_DIRECTED | NDIS_PACKET_TYPE_MULTICAST | \
    NDIS_PACKET_TYPE_ALL_MULTICAST | NDIS_PACKET_TYPE_BROADCAST | NDIS_PACKET_TYPE_PROMISCUOUS)

NDIS_STATUS KvpOidQuery(NDIS_OID oid, VOID *buffer, ULONG capacity,
                        ULONG *written, ULONG *needed)
{
    static const char vendor[] = "Kermaria VPN LAB_ONLY";
    ULONG value;
    const VOID *source = &value;
    ULONG size = sizeof(value);
    if (written == NULL || needed == NULL) return NDIS_STATUS_INVALID_DATA;
    *written = 0;
    *needed = 0;
    switch (oid) {
    case OID_GEN_MAXIMUM_TOTAL_SIZE:
    case OID_GEN_RECEIVE_BLOCK_SIZE:
    case OID_GEN_TRANSMIT_BLOCK_SIZE:
        value = 1514; break;
    case OID_GEN_RECEIVE_BUFFER_SPACE:
    case OID_GEN_TRANSMIT_BUFFER_SPACE:
        value = 1514 * 8; break;
    case OID_GEN_VENDOR_DESCRIPTION:
        source = vendor; size = sizeof(vendor); break;
    case OID_GEN_VENDOR_DRIVER_VERSION:
        value = 0x00010000; break;
    case OID_GEN_VENDOR_ID:
        value = 0x00ffffff; break;
    default: return NDIS_STATUS_NOT_SUPPORTED;
    }
    if (capacity < size) { *needed = size; return NDIS_STATUS_BUFFER_TOO_SHORT; }
    if (buffer == NULL) return NDIS_STATUS_INVALID_DATA;
    NdisMoveMemory(buffer, source, size);
    *written = size;
    return NDIS_STATUS_SUCCESS;
}

VOID KvpOidStateInitialize(KVP_OID_STATE *state)
{
    NdisZeroMemory(state, sizeof(*state));
    NdisAllocateSpinLock(&state->lock);
    state->lookahead = 1500;
}

VOID KvpOidStateDestroy(KVP_OID_STATE *state)
{
    NdisFreeSpinLock(&state->lock);
    NdisZeroMemory(state, sizeof(*state));
}

NDIS_STATUS KvpOidSet(KVP_OID_STATE *state, NDIS_OID oid, const VOID *buffer,
                      ULONG length, ULONG *read, ULONG *needed)
{
    ULONG value, count, i;
    const UCHAR *addresses = (const UCHAR *)buffer;
    if (state == NULL || read == NULL || needed == NULL) return NDIS_STATUS_INVALID_DATA;
    *read = 0;
    *needed = 0;
    if (oid == OID_GEN_CURRENT_PACKET_FILTER || oid == OID_GEN_CURRENT_LOOKAHEAD) {
        if (length != sizeof(ULONG) || buffer == NULL) {
            *needed = sizeof(ULONG);
            return NDIS_STATUS_INVALID_LENGTH;
        }
        NdisMoveMemory(&value, buffer, sizeof(value));
        if (oid == OID_GEN_CURRENT_PACKET_FILTER && (value & ~KVP_SUPPORTED_FILTERS) != 0)
            return NDIS_STATUS_NOT_SUPPORTED;
        if (oid == OID_GEN_CURRENT_LOOKAHEAD && value > 1500)
            return NDIS_STATUS_INVALID_DATA;
        NdisAcquireSpinLock(&state->lock);
        if (oid == OID_GEN_CURRENT_PACKET_FILTER) state->packet_filter = value;
        else state->lookahead = value;
        NdisReleaseSpinLock(&state->lock);
        *read = sizeof(ULONG);
        return NDIS_STATUS_SUCCESS;
    }
    if (oid != OID_802_3_MULTICAST_LIST) return NDIS_STATUS_NOT_SUPPORTED;
    if (length % KVP_ETHERNET_ADDRESS_LENGTH != 0 ||
        length > KVP_MULTICAST_LIMIT * KVP_ETHERNET_ADDRESS_LENGTH)
        return NDIS_STATUS_INVALID_LENGTH;
    if (length != 0 && buffer == NULL) return NDIS_STATUS_INVALID_DATA;
    count = length / KVP_ETHERNET_ADDRESS_LENGTH;
    for (i = 0; i < count; ++i) {
        const UCHAR *mac = addresses + i * KVP_ETHERNET_ADDRESS_LENGTH;
        if ((mac[0] & 1u) == 0) return NDIS_STATUS_INVALID_DATA;
    }
    NdisAcquireSpinLock(&state->lock);
    NdisZeroMemory(state->multicast, sizeof(state->multicast));
    if (length != 0) NdisMoveMemory(state->multicast, addresses, length);
    state->multicast_count = count;
    NdisReleaseSpinLock(&state->lock);
    *read = length;
    return NDIS_STATUS_SUCCESS;
}

int KvpOidAcceptDestination(KVP_OID_STATE *state, const UCHAR *destination,
                            const UCHAR *current_mac)
{
    ULONG i, j, filter;
    int broadcast = 1, directed = 1, accepted = 0;
    if (state == NULL || destination == NULL || current_mac == NULL) return 0;
    NdisAcquireSpinLock(&state->lock);
    filter = state->packet_filter;
    for (i = 0; i < KVP_ETHERNET_ADDRESS_LENGTH; ++i) {
        if (destination[i] != 0xff) broadcast = 0;
        if (destination[i] != current_mac[i]) directed = 0;
    }
    if ((filter & NDIS_PACKET_TYPE_PROMISCUOUS) != 0) accepted = 1;
    else if (broadcast) accepted = (filter & NDIS_PACKET_TYPE_BROADCAST) != 0;
    else if (directed) accepted = (filter & NDIS_PACKET_TYPE_DIRECTED) != 0;
    else if ((destination[0] & 1u) != 0) {
        if ((filter & NDIS_PACKET_TYPE_ALL_MULTICAST) != 0) accepted = 1;
        else if ((filter & NDIS_PACKET_TYPE_MULTICAST) != 0) {
            for (i = 0; i < state->multicast_count && !accepted; ++i) {
                accepted = 1;
                for (j = 0; j < KVP_ETHERNET_ADDRESS_LENGTH; ++j)
                    if (destination[j] != state->multicast[i][j]) accepted = 0;
            }
        }
    }
    NdisReleaseSpinLock(&state->lock);
    return accepted;
}
