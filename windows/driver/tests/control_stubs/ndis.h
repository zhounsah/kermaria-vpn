#ifndef TEST_NDIS_H
#define TEST_NDIS_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <wchar.h>
#define _Use_decl_annotations_
#define UNREFERENCED_PARAMETER(x) ((void)(x))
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
#define NDIS_STATUS_INVALID_DATA (-3)
#define NDIS_STATUS_SUCCESS 0
#define IO_NO_INCREMENT 0
#define NDIS_OBJECT_TYPE_DEVICE_OBJECT_ATTRIBUTES 0x80
#define NDIS_DEVICE_OBJECT_ATTRIBUTES_REVISION_1 1
#define NDIS_SIZEOF_DEVICE_OBJECT_ATTRIBUTES_REVISION_1 sizeof(NDIS_DEVICE_OBJECT_ATTRIBUTES)
typedef void VOID;
typedef void *NDIS_HANDLE;
typedef int NTSTATUS;
typedef int NDIS_STATUS;
typedef unsigned long ULONG;
typedef uintptr_t ULONG_PTR;
typedef unsigned char UCHAR;
typedef unsigned char BOOLEAN;
typedef struct { int active; int closing; } EX_RUNDOWN_REF;
#define ExInitializeRundownProtection(r) ((r)->active=0,(r)->closing=0)
#define ExAcquireRundownProtection(r) ((r)->closing ? 0 : (++(r)->active,1))
#define ExReleaseRundownProtection(r) (--(r)->active)
#define ExWaitForRundownProtectionRelease(r) ((r)->closing=1)
#define RtlCompareMemory(a,b,n) (memcmp((a),(b),(n)) == 0 ? (n) : 0)
#define RtlCopyMemory(a,b,n) memcpy((a),(b),(n))
typedef struct { unsigned short Length, MaximumLength; wchar_t *Buffer; } UNICODE_STRING, NDIS_STRING;
typedef struct { int unused; } DEVICE_OBJECT, *PDEVICE_OBJECT;
typedef struct { UNICODE_STRING FileName; void *FsContext; } FILE_OBJECT;
typedef struct { unsigned char MajorFunction; FILE_OBJECT *FileObject; struct { struct { ULONG IoControlCode, InputBufferLength, OutputBufferLength; } DeviceIoControl; } Parameters; } IO_STACK_LOCATION, *PIO_STACK_LOCATION;
typedef struct { struct { NTSTATUS Status; uintptr_t Information; } IoStatus; IO_STACK_LOCATION stack; struct { void *SystemBuffer; } AssociatedIrp; int RequestorMode; int complete; } IRP, *PIRP;
typedef NTSTATUS DRIVER_DISPATCH(PDEVICE_OBJECT, PIRP);
typedef DRIVER_DISPATCH *PDRIVER_DISPATCH;
typedef struct { struct { unsigned char Type, Revision; unsigned short Size; } Header; NDIS_STRING *DeviceName, *SymbolicName; PDRIVER_DISPATCH *MajorFunctions; ULONG ExtensionSize; UNICODE_STRING *DefaultSDDLString; const void *DeviceClassGuid; } NDIS_DEVICE_OBJECT_ATTRIBUTES;
#define NdisZeroMemory(p,n) memset((p),0,(n))
#define IoGetCurrentIrpStackLocation(i) (&(i)->stack)
#define IoCompleteRequest(i,n) ((void)(n), (i)->complete++)
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE, NDIS_DEVICE_OBJECT_ATTRIBUTES *, PDEVICE_OBJECT *, NDIS_HANDLE *);
VOID NdisDeregisterDeviceEx(NDIS_HANDLE);
#endif


