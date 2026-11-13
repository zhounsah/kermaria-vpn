/* LAB_ONLY: OIDs for a provisioned Ethernet miniport. Runtime NDIS untested. */
#include "ndis_oid_lab.h"

#define KVP_SUPPORTED_FILTERS (NDIS_PACKET_TYPE_DIRECTED | NDIS_PACKET_TYPE_MULTICAST | \
    NDIS_PACKET_TYPE_ALL_MULTICAST | NDIS_PACKET_TYPE_BROADCAST | NDIS_PACKET_TYPE_PROMISCUOUS)
#define KVP_ETHERNET_HEADER_LENGTH 14u
#define KVP_STATISTICS_FLAGS (NDIS_STATISTICS_FLAGS_VALID_DIRECTED_FRAMES_RCV | \
    NDIS_STATISTICS_FLAGS_VALID_MULTICAST_FRAMES_RCV | \
    NDIS_STATISTICS_FLAGS_VALID_BROADCAST_FRAMES_RCV | \
    NDIS_STATISTICS_FLAGS_VALID_BYTES_RCV | \
    NDIS_STATISTICS_FLAGS_VALID_RCV_DISCARDS | \
    NDIS_STATISTICS_FLAGS_VALID_RCV_ERROR | \
    NDIS_STATISTICS_FLAGS_VALID_DIRECTED_FRAMES_XMIT | \
    NDIS_STATISTICS_FLAGS_VALID_MULTICAST_FRAMES_XMIT | \
    NDIS_STATISTICS_FLAGS_VALID_BROADCAST_FRAMES_XMIT | \
    NDIS_STATISTICS_FLAGS_VALID_BYTES_XMIT | \
    NDIS_STATISTICS_FLAGS_VALID_XMIT_ERROR | \
    NDIS_STATISTICS_FLAGS_VALID_XMIT_DISCARDS | \
    NDIS_STATISTICS_FLAGS_VALID_DIRECTED_BYTES_RCV | \
    NDIS_STATISTICS_FLAGS_VALID_MULTICAST_BYTES_RCV | \
    NDIS_STATISTICS_FLAGS_VALID_BROADCAST_BYTES_RCV | \
    NDIS_STATISTICS_FLAGS_VALID_DIRECTED_BYTES_XMIT | \
    NDIS_STATISTICS_FLAGS_VALID_MULTICAST_BYTES_XMIT | \
    NDIS_STATISTICS_FLAGS_VALID_BROADCAST_BYTES_XMIT)

static NDIS_OID kvp_supported_oids[] = {
    OID_GEN_CURRENT_PACKET_FILTER, OID_GEN_CURRENT_LOOKAHEAD,
    OID_GEN_MAXIMUM_FRAME_SIZE, OID_GEN_MAXIMUM_TOTAL_SIZE,
    OID_GEN_RECEIVE_BLOCK_SIZE, OID_GEN_TRANSMIT_BLOCK_SIZE,
    OID_GEN_RECEIVE_BUFFER_SPACE, OID_GEN_TRANSMIT_BUFFER_SPACE,
    OID_GEN_VENDOR_DESCRIPTION, OID_GEN_VENDOR_DRIVER_VERSION, OID_GEN_VENDOR_ID,
    OID_GEN_SUPPORTED_LIST, OID_GEN_RCV_OK, OID_GEN_XMIT_OK,
    OID_GEN_STATISTICS, OID_GEN_INTERRUPT_MODERATION,
    OID_GEN_RCV_ERROR, OID_GEN_XMIT_ERROR, OID_GEN_RCV_DISCARDS,
    OID_GEN_XMIT_DISCARDS, OID_GEN_RCV_NO_BUFFER,
    OID_802_3_CURRENT_ADDRESS, OID_802_3_PERMANENT_ADDRESS,
    OID_802_3_MAXIMUM_LIST_SIZE, OID_802_3_MULTICAST_LIST
};

static NDIS_STATUS KvpCopyOid(const VOID *source, UINT size, VOID *buffer,
                              ULONG capacity, UINT *written, UINT *needed)
{
    if (capacity < size) { *needed = size; return NDIS_STATUS_BUFFER_TOO_SHORT; }
    if (size == 0) return NDIS_STATUS_SUCCESS;
    if (buffer == NULL) return NDIS_STATUS_INVALID_DATA;
    NdisMoveMemory(buffer, source, size);
    *written = size;
    return NDIS_STATUS_SUCCESS;
}

static NDIS_STATUS KvpCopyCounter(ULONG64 value, VOID *buffer, ULONG capacity,
                                  UINT *written, UINT *needed)
{
    if (capacity < sizeof(ULONG)) { *needed = sizeof(value); return NDIS_STATUS_INVALID_LENGTH; }
    if (buffer == NULL) return NDIS_STATUS_INVALID_DATA;
    if (capacity < sizeof(value)) {
        ULONG low = (ULONG)value;
        NdisMoveMemory(buffer, &low, sizeof(low));
        *written = sizeof(low);
        *needed = sizeof(value);
    } else {
        NdisMoveMemory(buffer, &value, sizeof(value));
        *written = sizeof(value);
    }
    return NDIS_STATUS_SUCCESS;
}

static VOID KvpAddCounter(ULONG64 *counter, ULONG64 amount)
{
    const ULONG64 maximum = (ULONG64)~(ULONG64)0;
    *counter = maximum - *counter < amount ? maximum : *counter + amount;
}

NDIS_OID *KvpOidSupportedList(ULONG *byte_length)
{
    if (byte_length == NULL) return NULL;
    *byte_length = (ULONG)sizeof(kvp_supported_oids);
    return kvp_supported_oids;
}

VOID KvpOidStateInitialize(KVP_OID_STATE *state)
{
    NdisZeroMemory(state, sizeof(*state));
    NdisAllocateSpinLock(&state->lock);
    state->lookahead = 1500;
    state->statistics.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    state->statistics.Header.Revision = NDIS_STATISTICS_INFO_REVISION_1;
    state->statistics.Header.Size = NDIS_SIZEOF_STATISTICS_INFO_REVISION_1;
    state->statistics.SupportedStatistics = KVP_STATISTICS_FLAGS;
}

VOID KvpOidStateDestroy(KVP_OID_STATE *state)
{
    NdisFreeSpinLock(&state->lock);
    NdisZeroMemory(state, sizeof(*state));
}

NDIS_STATUS KvpOidConfigureIdentity(KVP_OID_STATE *state, const UCHAR mac[6], ULONG mtu)
{
    NDIS_STATUS result = NDIS_STATUS_INVALID_DATA;
    ULONG i;
    UCHAR nonzero = 0;
    if (state == NULL || mac == NULL || (mac[0] & 1u) != 0u || mtu != 1500u)
        return result;
    for (i = 0; i < 6; ++i) nonzero = (UCHAR)(nonzero | mac[i]);
    if (!nonzero) return result;
    NdisAcquireSpinLock(&state->lock);
    if (!state->identity_ready) {
        NdisMoveMemory(state->mac, mac, KVP_ETHERNET_ADDRESS_LENGTH);
        state->mtu = mtu;
        state->identity_ready = 1;
        result = NDIS_STATUS_SUCCESS;
    }
    NdisReleaseSpinLock(&state->lock);
    return result;
}

NDIS_STATUS KvpOidQuery(KVP_OID_STATE *state, NDIS_OID oid, VOID *buffer,
                        ULONG capacity, UINT *written, UINT *needed)
{
    static const char vendor[] = "Kermaria VPN LAB_ONLY";
    ULONG value = 0;
    ULONG64 counter = 0;
    const VOID *source = &value;
    UINT size = sizeof(value);
    UCHAR mac[KVP_ETHERNET_ADDRESS_LENGTH];
    UCHAR multicast[KVP_MULTICAST_LIMIT][KVP_ETHERNET_ADDRESS_LENGTH];
    NDIS_STATISTICS_INFO statistics;
    NDIS_INTERRUPT_MODERATION_PARAMETERS moderation;
    if (state == NULL || written == NULL || needed == NULL) return NDIS_STATUS_INVALID_DATA;
    *written = 0;
    *needed = 0;
    if (!state->identity_ready) return NDIS_STATUS_INVALID_DATA;
    switch (oid) {
    case OID_GEN_MAXIMUM_FRAME_SIZE: value = state->mtu; break;
    case OID_GEN_MAXIMUM_TOTAL_SIZE:
    case OID_GEN_RECEIVE_BLOCK_SIZE:
    case OID_GEN_TRANSMIT_BLOCK_SIZE:
        value = state->mtu + KVP_ETHERNET_HEADER_LENGTH; break;
    case OID_GEN_RECEIVE_BUFFER_SPACE:
    case OID_GEN_TRANSMIT_BUFFER_SPACE:
        value = (state->mtu + KVP_ETHERNET_HEADER_LENGTH) * 8u; break;
    case OID_GEN_VENDOR_DESCRIPTION:
        source = vendor; size = (UINT)sizeof(vendor); break;
    case OID_GEN_VENDOR_DRIVER_VERSION: value = 0x00010000u; break;
    case OID_GEN_VENDOR_ID: value = 0x00ffffffu; break;
    case OID_GEN_SUPPORTED_LIST:
        source = kvp_supported_oids; size = (UINT)sizeof(kvp_supported_oids); break;
    case OID_802_3_MAXIMUM_LIST_SIZE: value = KVP_MULTICAST_LIMIT; break;
    case OID_GEN_CURRENT_PACKET_FILTER:
    case OID_GEN_CURRENT_LOOKAHEAD:
        NdisAcquireSpinLock(&state->lock);
        value = oid == OID_GEN_CURRENT_PACKET_FILTER ? state->packet_filter : state->lookahead;
        NdisReleaseSpinLock(&state->lock);
        break;
    case OID_802_3_CURRENT_ADDRESS:
    case OID_802_3_PERMANENT_ADDRESS:
        NdisAcquireSpinLock(&state->lock);
        NdisMoveMemory(mac, state->mac, sizeof(mac));
        NdisReleaseSpinLock(&state->lock);
        source = mac; size = sizeof(mac); break;
    case OID_802_3_MULTICAST_LIST:
        NdisAcquireSpinLock(&state->lock);
        size = state->multicast_count * KVP_ETHERNET_ADDRESS_LENGTH;
        if (size != 0) NdisMoveMemory(multicast, state->multicast, size);
        NdisReleaseSpinLock(&state->lock);
        source = multicast; break;
    case OID_GEN_STATISTICS:
        NdisAcquireSpinLock(&state->lock);
        NdisMoveMemory(&statistics, &state->statistics, sizeof(statistics));
        NdisReleaseSpinLock(&state->lock);
        source = &statistics; size = sizeof(statistics); break;
    case OID_GEN_INTERRUPT_MODERATION:
        NdisZeroMemory(&moderation, sizeof(moderation));
        moderation.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
        moderation.Header.Revision = NDIS_INTERRUPT_MODERATION_PARAMETERS_REVISION_1;
        moderation.Header.Size = NDIS_SIZEOF_INTERRUPT_MODERATION_PARAMETERS_REVISION_1;
        moderation.InterruptModeration = NdisInterruptModerationNotSupported;
        source = &moderation; size = sizeof(moderation); break;
    case OID_GEN_RCV_OK:
    case OID_GEN_XMIT_OK:
    case OID_GEN_RCV_ERROR:
    case OID_GEN_XMIT_ERROR:
    case OID_GEN_RCV_DISCARDS:
    case OID_GEN_XMIT_DISCARDS:
    case OID_GEN_RCV_NO_BUFFER:
        NdisAcquireSpinLock(&state->lock);
        if (oid == OID_GEN_RCV_OK) counter = state->rx_ok;
        else if (oid == OID_GEN_XMIT_OK) counter = state->tx_ok;
        else if (oid == OID_GEN_RCV_ERROR) counter = state->statistics.ifInErrors;
        else if (oid == OID_GEN_XMIT_ERROR) counter = state->statistics.ifOutErrors;
        else if (oid == OID_GEN_RCV_DISCARDS || oid == OID_GEN_RCV_NO_BUFFER)
            counter = state->statistics.ifInDiscards;
        else counter = state->statistics.ifOutDiscards;
        NdisReleaseSpinLock(&state->lock);
        return KvpCopyCounter(counter, buffer, capacity, written, needed);
    default: return NDIS_STATUS_NOT_SUPPORTED;
    }
    return KvpCopyOid(source, size, buffer, capacity, written, needed);
}

NDIS_STATUS KvpOidSet(KVP_OID_STATE *state, NDIS_OID oid, const VOID *buffer,
                      ULONG length, UINT *read, UINT *needed)
{
    ULONG value, count, i;
    const UCHAR *addresses = (const UCHAR *)buffer;
    NDIS_INTERRUPT_MODERATION_PARAMETERS moderation;
    if (state == NULL || read == NULL || needed == NULL) return NDIS_STATUS_INVALID_DATA;
    *read = 0;
    *needed = 0;
    if (!state->identity_ready) return NDIS_STATUS_INVALID_DATA;
    if (oid == OID_GEN_INTERRUPT_MODERATION) {
        if (length < sizeof(moderation)) { *needed = sizeof(moderation); return NDIS_STATUS_INVALID_LENGTH; }
        if (buffer == NULL) return NDIS_STATUS_INVALID_DATA;
        NdisMoveMemory(&moderation, buffer, sizeof(moderation));
        if (moderation.Header.Type != NDIS_OBJECT_TYPE_DEFAULT ||
            moderation.Header.Revision != NDIS_INTERRUPT_MODERATION_PARAMETERS_REVISION_1 ||
            moderation.Header.Size < NDIS_SIZEOF_INTERRUPT_MODERATION_PARAMETERS_REVISION_1)
            return NDIS_STATUS_INVALID_DATA;
        /* No hardware interrupt exists; enabling moderation is impossible. */
        return NDIS_STATUS_INVALID_DATA;
    }
    if (oid == OID_GEN_CURRENT_PACKET_FILTER || oid == OID_GEN_CURRENT_LOOKAHEAD) {
        if (length != sizeof(ULONG) || buffer == NULL) {
            *needed = sizeof(ULONG);
            return NDIS_STATUS_INVALID_LENGTH;
        }
        NdisMoveMemory(&value, buffer, sizeof(value));
        if (oid == OID_GEN_CURRENT_PACKET_FILTER && (value & ~KVP_SUPPORTED_FILTERS) != 0)
            return NDIS_STATUS_NOT_SUPPORTED;
        if (oid == OID_GEN_CURRENT_LOOKAHEAD && value > state->mtu)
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
        const UCHAR *address = addresses + i * KVP_ETHERNET_ADDRESS_LENGTH;
        if ((address[0] & 1u) == 0) return NDIS_STATUS_INVALID_DATA;
    }
    NdisAcquireSpinLock(&state->lock);
    NdisZeroMemory(state->multicast, sizeof(state->multicast));
    if (length != 0) NdisMoveMemory(state->multicast, addresses, length);
    state->multicast_count = count;
    NdisReleaseSpinLock(&state->lock);
    *read = length;
    return NDIS_STATUS_SUCCESS;
}

static VOID KvpOidRecordSuccess(KVP_OID_STATE *state, const UCHAR destination[6],
                                ULONG length, int transmit)
{
    ULONG i;
    int broadcast = 1;
    NDIS_STATISTICS_INFO *stats;
    if (state == NULL || destination == NULL || length < 60u || length > 1518u) return;
    for (i = 0; i < 6u; ++i) if (destination[i] != 0xffu) broadcast = 0;
    NdisAcquireSpinLock(&state->lock);
    stats = &state->statistics;
    if (transmit) {
        KvpAddCounter(&state->tx_ok, 1);
        KvpAddCounter(&stats->ifHCOutOctets, length);
        if (broadcast) {
            KvpAddCounter(&stats->ifHCOutBroadcastPkts, 1);
            KvpAddCounter(&stats->ifHCOutBroadcastOctets, length);
        } else if ((destination[0] & 1u) != 0) {
            KvpAddCounter(&stats->ifHCOutMulticastPkts, 1);
            KvpAddCounter(&stats->ifHCOutMulticastOctets, length);
        } else {
            KvpAddCounter(&stats->ifHCOutUcastPkts, 1);
            KvpAddCounter(&stats->ifHCOutUcastOctets, length);
        }
    } else {
        KvpAddCounter(&state->rx_ok, 1);
        KvpAddCounter(&stats->ifHCInOctets, length);
        if (broadcast) {
            KvpAddCounter(&stats->ifHCInBroadcastPkts, 1);
            KvpAddCounter(&stats->ifHCInBroadcastOctets, length);
        } else if ((destination[0] & 1u) != 0) {
            KvpAddCounter(&stats->ifHCInMulticastPkts, 1);
            KvpAddCounter(&stats->ifHCInMulticastOctets, length);
        } else {
            KvpAddCounter(&stats->ifHCInUcastPkts, 1);
            KvpAddCounter(&stats->ifHCInUcastOctets, length);
        }
    }
    NdisReleaseSpinLock(&state->lock);
}

VOID KvpOidRecordTxServiceHandoff(KVP_OID_STATE *state, ULONG length)
{
    /* A successful TX_PULL is only a local handoff, never proof of QUIC TX. */
    if (state == NULL || length < 60u || length > 1514u) return;
    NdisAcquireSpinLock(&state->lock);
    KvpAddCounter(&state->tx_service_handoff, 1);
    KvpAddCounter(&state->tx_service_bytes, length);
    NdisReleaseSpinLock(&state->lock);
}

VOID KvpOidRecordTxSuccess(KVP_OID_STATE *state, const UCHAR destination[6], ULONG length)
{ KvpOidRecordSuccess(state, destination, length, 1); }
VOID KvpOidRecordRxSuccess(KVP_OID_STATE *state, const UCHAR destination[6], ULONG length)
{ KvpOidRecordSuccess(state, destination, length, 0); }
VOID KvpOidRecordTxDiscard(KVP_OID_STATE *state)
{
    if (state == NULL) return;
    NdisAcquireSpinLock(&state->lock);
    KvpAddCounter(&state->statistics.ifOutDiscards, 1);
    NdisReleaseSpinLock(&state->lock);
}
VOID KvpOidRecordRxDiscard(KVP_OID_STATE *state)
{
    if (state == NULL) return;
    NdisAcquireSpinLock(&state->lock);
    KvpAddCounter(&state->statistics.ifInDiscards, 1);
    NdisReleaseSpinLock(&state->lock);
}

int KvpOidAcceptDestination(KVP_OID_STATE *state, const UCHAR *destination,
                            const UCHAR *current_mac)
{
    ULONG i, j, filter;
    int broadcast = 1, directed = 1, accepted = 0;
    if (state == NULL || destination == NULL || current_mac == NULL || !state->identity_ready) return 0;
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
