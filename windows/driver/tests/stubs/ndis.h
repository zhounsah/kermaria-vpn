/* Test stub only; does not implement or validate the WDK ABI or IRQL. */
#ifndef KVP_TEST_NDIS_H
#define KVP_TEST_NDIS_H
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef void VOID;
typedef void *PVOID;
typedef unsigned char UCHAR;
typedef uint32_t ULONG;
typedef uint64_t ULONG64;
typedef unsigned int UINT;
typedef int NDIS_STATUS;
typedef uint32_t NDIS_OID;
typedef void *NDIS_HANDLE;
typedef pthread_mutex_t NDIS_SPIN_LOCK;
typedef struct _NET_BUFFER { ULONG length; UCHAR *data; struct _NET_BUFFER *next; } NET_BUFFER, *PNET_BUFFER;
typedef struct _NET_BUFFER_LIST { PNET_BUFFER first; struct _NET_BUFFER_LIST *next; NDIS_STATUS status;
#ifdef KVP_STUB_RX
    NDIS_HANDLE SourceHandle;
#endif
#ifdef KVP_STUB_TX_METADATA
    PVOID test_info[8];
#endif
} NET_BUFFER_LIST, *PNET_BUFFER_LIST;
typedef union _NDIS_TCP_IP_CHECKSUM_NET_BUFFER_LIST_INFO {
    struct { uint32_t IsIPv4:1, IsIPv6:1, TcpChecksum:1, UdpChecksum:1, IpHeaderChecksum:1,
        Reserved:11, TcpHeaderOffset:10; } Transmit;
    PVOID Value;
} NDIS_TCP_IP_CHECKSUM_NET_BUFFER_LIST_INFO;
enum { TcpIpChecksumNetBufferListInfo, Ieee8021QNetBufferListInfo,
    TcpLargeSendNetBufferListInfo, IPsecOffloadV1NetBufferListInfo,
    IPsecOffloadV2NetBufferListInfo, IPsecOffloadV2TunnelNetBufferListInfo,
    IPsecOffloadV2HeaderNetBufferListInfo, UdpSegmentationOffloadInfo };
#ifdef KVP_STUB_TX_METADATA
#define NET_BUFFER_LIST_INFO(nbl,id) ((nbl)->test_info[(id)])
#else
#define NET_BUFFER_LIST_INFO(nbl,id) ((void)(nbl),(void)(id),(PVOID)0)
#endif
#define NDIS_STATUS_SUCCESS 0
#define NDIS_STATUS_INVALID_DATA 1
#define NDIS_STATUS_INVALID_LENGTH 2
#define NDIS_STATUS_RESOURCES 3
#define NDIS_STATUS_FAILURE 4
#define NDIS_STATUS_BUFFER_TOO_SHORT 5
#define NDIS_STATUS_NOT_SUPPORTED 6
#define NDIS_STATUS_PAUSED 7
#define NDIS_STATUS_PENDING 8
#define NDIS_STATUS_NOT_ACCEPTED 9
#define OID_GEN_CURRENT_PACKET_FILTER 1
#define OID_GEN_CURRENT_LOOKAHEAD 2
#define OID_802_3_MULTICAST_LIST 3
#define OID_GEN_MAXIMUM_TOTAL_SIZE 4
#define OID_GEN_RECEIVE_BLOCK_SIZE 5
#define OID_GEN_TRANSMIT_BLOCK_SIZE 6
#define OID_GEN_RECEIVE_BUFFER_SPACE 7
#define OID_GEN_TRANSMIT_BUFFER_SPACE 8
#define OID_GEN_VENDOR_DESCRIPTION 9
#define OID_GEN_VENDOR_DRIVER_VERSION 10
#define OID_GEN_VENDOR_ID 11
#define OID_GEN_MAXIMUM_FRAME_SIZE 12
#define OID_GEN_SUPPORTED_LIST 13
#define OID_GEN_RCV_OK 14
#define OID_GEN_XMIT_OK 15
#define OID_GEN_STATISTICS 16
#define OID_GEN_INTERRUPT_MODERATION 17
#define OID_GEN_RCV_ERROR 18
#define OID_GEN_XMIT_ERROR 19
#define OID_GEN_RCV_DISCARDS 20
#define OID_GEN_XMIT_DISCARDS 21
#define OID_GEN_RCV_NO_BUFFER 22
#define OID_802_3_CURRENT_ADDRESS 23
#define OID_802_3_PERMANENT_ADDRESS 24
#define OID_802_3_MAXIMUM_LIST_SIZE 25
#define NDIS_OBJECT_TYPE_DEFAULT 0
#define NDIS_STATISTICS_INFO_REVISION_1 1
#define NDIS_INTERRUPT_MODERATION_PARAMETERS_REVISION_1 1
#define NdisInterruptModerationNotSupported 1
#define NDIS_STATISTICS_FLAGS_VALID_DIRECTED_FRAMES_RCV 0x00000001u
#define NDIS_STATISTICS_FLAGS_VALID_MULTICAST_FRAMES_RCV 0x00000002u
#define NDIS_STATISTICS_FLAGS_VALID_BROADCAST_FRAMES_RCV 0x00000004u
#define NDIS_STATISTICS_FLAGS_VALID_BYTES_RCV 0x00000008u
#define NDIS_STATISTICS_FLAGS_VALID_RCV_DISCARDS 0x00000010u
#define NDIS_STATISTICS_FLAGS_VALID_RCV_ERROR 0x00000020u
#define NDIS_STATISTICS_FLAGS_VALID_DIRECTED_FRAMES_XMIT 0x00000040u
#define NDIS_STATISTICS_FLAGS_VALID_MULTICAST_FRAMES_XMIT 0x00000080u
#define NDIS_STATISTICS_FLAGS_VALID_BROADCAST_FRAMES_XMIT 0x00000100u
#define NDIS_STATISTICS_FLAGS_VALID_BYTES_XMIT 0x00000200u
#define NDIS_STATISTICS_FLAGS_VALID_XMIT_ERROR 0x00000400u
#define NDIS_STATISTICS_FLAGS_VALID_XMIT_DISCARDS 0x00008000u
#define NDIS_STATISTICS_FLAGS_VALID_DIRECTED_BYTES_RCV 0x00010000u
#define NDIS_STATISTICS_FLAGS_VALID_MULTICAST_BYTES_RCV 0x00020000u
#define NDIS_STATISTICS_FLAGS_VALID_BROADCAST_BYTES_RCV 0x00040000u
#define NDIS_STATISTICS_FLAGS_VALID_DIRECTED_BYTES_XMIT 0x00080000u
#define NDIS_STATISTICS_FLAGS_VALID_MULTICAST_BYTES_XMIT 0x00100000u
#define NDIS_STATISTICS_FLAGS_VALID_BROADCAST_BYTES_XMIT 0x00200000u
#define NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES 1
#define NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES 2
#define NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES_REVISION_1 1
#define NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES_REVISION_1 1
#define NdisInterfaceInternal 0
#define NdisMedium802_3 0
#define NdisPhysicalMediumUnspecified 0
#define MediaConnectStateDisconnected 0
#define MediaDuplexStateUnknown 0
#define NET_IF_ACCESS_BROADCAST 1
#define NET_IF_DIRECTION_SENDRECEIVE 0
#define NET_IF_CONNECTION_DEDICATED 1
#define IF_TYPE_ETHERNET_CSMACD 6
typedef struct { UCHAR Type, Revision; unsigned short Size; } KVP_STUB_HEADER;
typedef struct {
    KVP_STUB_HEADER Header;
    UCHAR ProtocolId, fAllocateNetBuffer;
    unsigned short ContextSize;
    ULONG PoolTag, DataSize, Flags;
} NET_BUFFER_LIST_POOL_PARAMETERS;
#define NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1 1
#define NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1 sizeof(NET_BUFFER_LIST_POOL_PARAMETERS)
#define NDIS_PROTOCOL_ID_DEFAULT 0
NDIS_HANDLE NdisAllocateNetBufferListPool(NDIS_HANDLE handle, const NET_BUFFER_LIST_POOL_PARAMETERS *parameters);
void NdisFreeNetBufferListPool(NDIS_HANDLE pool);
typedef struct _NDIS_STATISTICS_INFO {
    KVP_STUB_HEADER Header;
    ULONG SupportedStatistics;
    ULONG64 ifInDiscards, ifInErrors, ifHCInOctets;
    ULONG64 ifHCInUcastPkts, ifHCInMulticastPkts, ifHCInBroadcastPkts;
    ULONG64 ifHCOutOctets, ifHCOutUcastPkts, ifHCOutMulticastPkts;
    ULONG64 ifHCOutBroadcastPkts, ifOutErrors, ifOutDiscards;
    ULONG64 ifHCInUcastOctets, ifHCInMulticastOctets, ifHCInBroadcastOctets;
    ULONG64 ifHCOutUcastOctets, ifHCOutMulticastOctets, ifHCOutBroadcastOctets;
} NDIS_STATISTICS_INFO;
#define NDIS_SIZEOF_STATISTICS_INFO_REVISION_1 sizeof(NDIS_STATISTICS_INFO)
typedef struct _NDIS_INTERRUPT_MODERATION_PARAMETERS {
    KVP_STUB_HEADER Header;
    ULONG Flags;
    int InterruptModeration;
} NDIS_INTERRUPT_MODERATION_PARAMETERS;
#define NDIS_SIZEOF_INTERRUPT_MODERATION_PARAMETERS_REVISION_1 sizeof(NDIS_INTERRUPT_MODERATION_PARAMETERS)
typedef struct { KVP_STUB_HEADER Header; NDIS_HANDLE MiniportAdapterContext; int InterfaceType; } NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES;
typedef struct {
    KVP_STUB_HEADER Header; int MediaType, PhysicalMediumType; ULONG MtuSize;
    uint64_t MaxXmitLinkSpeed, XmitLinkSpeed, MaxRcvLinkSpeed, RcvLinkSpeed;
    int MediaConnectState, MediaDuplexState; ULONG LookaheadSize, SupportedPacketFilters, MaxMulticastListSize;
    unsigned short MacAddressLength; UCHAR PermanentMacAddress[32], CurrentMacAddress[32];
    int AccessType, DirectionType, ConnectionType, IfType, IfConnectorPresent;
    NDIS_OID *SupportedOidList; ULONG SupportedOidListLength;
} NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES;
typedef void *PNDIS_MINIPORT_ADAPTER_ATTRIBUTES;
#define NDIS_SIZEOF_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES_REVISION_1 sizeof(NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES)
#define NDIS_SIZEOF_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES_REVISION_1 sizeof(NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES)
NDIS_STATUS NdisMSetMiniportAttributes(NDIS_HANDLE handle, PNDIS_MINIPORT_ADAPTER_ATTRIBUTES attributes);
#ifdef KVP_STUB_RX
typedef struct { UCHAR *bytes; ULONG length; } MDL, *PMDL;
#define FALSE 0
#define DISPATCH_LEVEL 2
#define NDIS_DEFAULT_PORT_NUMBER 0
#define NDIS_RECEIVE_FLAGS_RESOURCES 1u
#define NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL 2u
PMDL IoAllocateMdl(void *address, ULONG length, int secondary, int charge, void *irp);
void IoFreeMdl(PMDL mdl);
void MmBuildMdlForNonPagedPool(PMDL mdl);
PNET_BUFFER_LIST NdisAllocateNetBufferAndNetBufferList(NDIS_HANDLE pool, int context_size, int backfill, PMDL mdl, ULONG offset, ULONG length);
void NdisFreeNetBufferList(PNET_BUFFER_LIST list);
int KeGetCurrentIrql(void);
void NdisMIndicateReceiveNetBufferLists(NDIS_HANDLE adapter, PNET_BUFFER_LIST list, int port, ULONG count, ULONG flags);
#endif
#define NDIS_PACKET_TYPE_DIRECTED 1u
#define NDIS_PACKET_TYPE_MULTICAST 2u
#define NDIS_PACKET_TYPE_ALL_MULTICAST 4u
#define NDIS_PACKET_TYPE_BROADCAST 8u
#define NDIS_PACKET_TYPE_PROMISCUOUS 32u
#define POOL_FLAG_NON_PAGED 1
#define NET_BUFFER_DATA_LENGTH(x) ((x)->length)
#define NET_BUFFER_NEXT_NB(x) ((x)->next)
#define NET_BUFFER_LIST_FIRST_NB(x) ((x)->first)
#define NET_BUFFER_LIST_NEXT_NBL(x) ((x)->next)
#define NET_BUFFER_LIST_STATUS(x) ((x)->status)
#define NdisZeroMemory(p,n) memset((p),0,(n))
#define NdisMoveMemory(d,s,n) memmove((d),(s),(n))
#ifdef KVP_STUB_FAILURE_INJECTION
extern int kvp_test_alloc_fail_after;
#endif
static inline void *ExAllocatePool2(int flags, size_t n, int tag) {
    (void)flags; (void)tag;
#ifdef KVP_STUB_FAILURE_INJECTION
    if (kvp_test_alloc_fail_after == 0) return NULL;
    if (kvp_test_alloc_fail_after > 0) --kvp_test_alloc_fail_after;
#endif
    return malloc(n);
}
static inline void ExFreePoolWithTag(void *p, int tag) { (void)tag; free(p); }
static inline void NdisAllocateSpinLock(NDIS_SPIN_LOCK *p) { (void)pthread_mutex_init(p, NULL); }
static inline void NdisFreeSpinLock(NDIS_SPIN_LOCK *p) { (void)pthread_mutex_destroy(p); }
static inline void NdisAcquireSpinLock(NDIS_SPIN_LOCK *p) { (void)pthread_mutex_lock(p); }
static inline void NdisReleaseSpinLock(NDIS_SPIN_LOCK *p) { (void)pthread_mutex_unlock(p); }
#ifdef KVP_STUB_QUEUE_HOOK
extern void kvp_test_before_get_data(PNET_BUFFER buffer);
#endif
static inline void *NdisGetDataBuffer(PNET_BUFFER b, ULONG n, void *storage, ULONG align, ULONG offset) {
    (void)storage; (void)align; (void)offset;
#ifdef KVP_STUB_QUEUE_HOOK
    kvp_test_before_get_data(b);
#endif
    return n <= b->length ? b->data : NULL;
}
#endif
