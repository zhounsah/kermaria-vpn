#ifndef KVP_LINK_TEST_NDIS_H
#define KVP_LINK_TEST_NDIS_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef void *NDIS_HANDLE;
typedef unsigned char BOOLEAN, UCHAR;
typedef unsigned long ULONG;
typedef int NDIS_STATUS;
typedef struct { UCHAR Type, Revision; unsigned short Size; } NDIS_OBJECT_HEADER;
typedef struct {
    NDIS_OBJECT_HEADER Header;
    int MediaConnectState, MediaDuplexState;
    uint64_t XmitLinkSpeed, RcvLinkSpeed;
    int PauseFunctions;
    ULONG AutoNegotiationFlags;
} NDIS_LINK_STATE;
typedef struct {
    NDIS_OBJECT_HEADER Header;
    NDIS_HANDLE SourceHandle;
    int PortNumber;
    NDIS_STATUS StatusCode;
    ULONG Flags;
    NDIS_HANDLE DestinationHandle;
    void *RequestId, *StatusBuffer;
    ULONG StatusBufferSize;
} NDIS_STATUS_INDICATION;
#define NDIS_STATUS_INVALID_DATA 1
#define NDIS_STATUS_SUCCESS 0
#define NDIS_OBJECT_TYPE_DEFAULT 1
#define NDIS_OBJECT_TYPE_STATUS_INDICATION 2
#define NDIS_LINK_STATE_REVISION_1 1
#define NDIS_STATUS_INDICATION_REVISION_1 1
#define NDIS_SIZEOF_LINK_STATE_REVISION_1 sizeof(NDIS_LINK_STATE)
#define NDIS_SIZEOF_STATUS_INDICATION_REVISION_1 sizeof(NDIS_STATUS_INDICATION)
#define MediaConnectStateDisconnected 0
#define MediaConnectStateConnected 1
#define MediaDuplexStateUnknown 0
#define MediaDuplexStateFull 2
#define NdisPauseFunctionsUnsupported 0
#define NDIS_DEFAULT_PORT_NUMBER 0
#define NDIS_STATUS_LINK_STATE 42
#define DISPATCH_LEVEL 2
#define NdisZeroMemory(p,n) memset((p),0,(n))
int KeGetCurrentIrql(void);
void NdisMIndicateStatusEx(NDIS_HANDLE, NDIS_STATUS_INDICATION *);
#endif
