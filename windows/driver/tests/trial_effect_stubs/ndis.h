#ifndef KVP_EFFECT_PRODUCER_STUB_NDIS_H
#define KVP_EFFECT_PRODUCER_STUB_NDIS_H
#define ExAllocatePool2 KvpEffectBaseAllocate
#include "../link_session_stubs/ndis.h"
#undef ExAllocatePool2
static inline void *ExAllocatePool2(int flags,size_t size,int tag)
{ void *p=KvpEffectBaseAllocate(flags,size,tag); if(p) memset(p,0,size); return p; }
#include <wchar.h>
#define TRUE 1
#define IO_NO_INCREMENT 0
#define NDIS_SEND_FLAGS_DISPATCH_LEVEL 1
#define NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL 1
#define RtlCompareMemory(a,b,n) (memcmp((a),(b),(n))==0 ? (n) : 0)
typedef int NDIS_PORT_NUMBER;
typedef int KEVENT;
static inline void KeClearEvent(KEVENT *p) { *p=0; }
static inline void KeSetEvent(KEVENT *p,int i,int w) { (void)i;(void)w; *p=1; }
void NdisMSendNetBufferListsComplete(NDIS_HANDLE,PNET_BUFFER_LIST,ULONG);
void NdisMPauseComplete(NDIS_HANDLE);
typedef void NDIS_IO_WORKITEM_FUNCTION(PVOID,NDIS_HANDLE);
NDIS_HANDLE NdisAllocateIoWorkItem(NDIS_HANDLE);
void NdisFreeIoWorkItem(NDIS_HANDLE);
void NdisQueueIoWorkItem(NDIS_HANDLE,NDIS_IO_WORKITEM_FUNCTION *,PVOID);
#define RTL_CONSTANT_STRING(s) { (unsigned short)(sizeof(s)-sizeof(wchar_t)), (unsigned short)sizeof(s), (wchar_t *)(s) }
#define CTL_CODE(t,f,m,a) (((t)<<16)|((a)<<14)|((f)<<2)|(m))
#define FILE_DEVICE_UNKNOWN 0x22
#define FILE_READ_DATA 1
#define FILE_WRITE_DATA 2
#define METHOD_BUFFERED 0
#define IRP_MJ_CREATE 0
#define IRP_MJ_CLOSE 2
#define IRP_MJ_DEVICE_CONTROL 14
#define IRP_MJ_CLEANUP 18
#define IRP_MJ_MAXIMUM_FUNCTION 27
#define STATUS_ACCESS_DENIED (-1)
#define STATUS_INVALID_DEVICE_REQUEST (-2)
#define STATUS_SUCCESS 0
#define STATUS_INVALID_PARAMETER (-4)
#define STATUS_BUFFER_TOO_SMALL (-5)
#define STATUS_DELETE_PENDING (-6)
#define STATUS_INSUFFICIENT_RESOURCES (-7)
#define STATUS_NOT_FOUND (-9)
#define STATUS_DEVICE_BUSY (-10)
#define STATUS_INTERNAL_ERROR (-11)
typedef int NTSTATUS;
typedef uintptr_t ULONG_PTR;
typedef struct { unsigned short Length,MaximumLength; wchar_t *Buffer; } UNICODE_STRING,NDIS_STRING;
typedef struct { int unused; } DEVICE_OBJECT,*PDEVICE_OBJECT;
typedef struct { UNICODE_STRING FileName; void *FsContext; } FILE_OBJECT;
typedef struct { UCHAR MajorFunction; FILE_OBJECT *FileObject;
    struct { struct { ULONG IoControlCode,InputBufferLength,OutputBufferLength; } DeviceIoControl; } Parameters;
} IO_STACK_LOCATION,*PIO_STACK_LOCATION;
typedef struct { struct { NTSTATUS Status; uintptr_t Information; } IoStatus; IO_STACK_LOCATION stack;
    struct { void *SystemBuffer; } AssociatedIrp; int RequestorMode,complete; } IRP,*PIRP;
typedef NTSTATUS DRIVER_DISPATCH(PDEVICE_OBJECT,PIRP);
typedef DRIVER_DISPATCH *PDRIVER_DISPATCH;
typedef struct { struct { UCHAR Type,Revision; unsigned short Size; } Header;
    NDIS_STRING *DeviceName,*SymbolicName; PDRIVER_DISPATCH *MajorFunctions; ULONG ExtensionSize;
    UNICODE_STRING *DefaultSDDLString; const void *DeviceClassGuid; } NDIS_DEVICE_OBJECT_ATTRIBUTES;
#define NDIS_OBJECT_TYPE_DEVICE_OBJECT_ATTRIBUTES 0x80
#define NDIS_DEVICE_OBJECT_ATTRIBUTES_REVISION_1 1
#define NDIS_SIZEOF_DEVICE_OBJECT_ATTRIBUTES_REVISION_1 sizeof(NDIS_DEVICE_OBJECT_ATTRIBUTES)
#define IoGetCurrentIrpStackLocation(i) (&(i)->stack)
void KvpTestComplete(PIRP);
#define IoCompleteRequest(i,n) ((void)(n),KvpTestComplete(i))
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE,NDIS_DEVICE_OBJECT_ATTRIBUTES *,PDEVICE_OBJECT *,NDIS_HANDLE *);
void NdisDeregisterDeviceEx(NDIS_HANDLE);
#endif
