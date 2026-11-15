#ifndef TEST_NDIS_H
#define TEST_NDIS_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <wchar.h>
#include <pthread.h>
#include <stdlib.h>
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
#define STATUS_INSUFFICIENT_RESOURCES (-7)
#define STATUS_NOT_FOUND (-9)
#define STATUS_DEVICE_BUSY (-10)
#define STATUS_INTERNAL_ERROR (-11)
#define NDIS_STATUS_INVALID_DATA (-3)
#define NDIS_STATUS_SUCCESS 0
#define NDIS_STATUS_NOT_ACCEPTED (-8)
#define NDIS_STATUS_RESOURCES (-12)
#define NDIS_STATUS_FAILURE (-13)
#define NDIS_STATUS_PAUSED (-14)
#define NDIS_STATUS_BUFFER_TOO_SHORT (-15)
#define NDIS_STATUS_INVALID_LENGTH (-16)
#define NDIS_STATUS_NOT_SUPPORTED (-17)
#define FALSE 0
#define TRUE 1
#define POOL_FLAG_NON_PAGED 1
#define PASSIVE_LEVEL 0
#define DISPATCH_LEVEL 2
#define IO_NO_INCREMENT 0
#define NDIS_OBJECT_TYPE_DEVICE_OBJECT_ATTRIBUTES 0x80
#define NDIS_DEVICE_OBJECT_ATTRIBUTES_REVISION_1 1
#define NDIS_SIZEOF_DEVICE_OBJECT_ATTRIBUTES_REVISION_1 sizeof(NDIS_DEVICE_OBJECT_ATTRIBUTES)
typedef void VOID;
typedef void *PVOID;
typedef void *NDIS_HANDLE;
typedef int NTSTATUS;
typedef int NDIS_STATUS;
typedef unsigned long ULONG;
typedef unsigned int UINT;
typedef ULONG NDIS_OID;
typedef struct { uint64_t ifInDiscards; unsigned char unused[120]; } NDIS_STATISTICS_INFO;
#define OID_GEN_MAXIMUM_TOTAL_SIZE 0x00010111u
typedef uint64_t ULONG64;
typedef uintptr_t ULONG_PTR;
typedef unsigned char UCHAR;
typedef unsigned char BOOLEAN;
typedef struct _NET_BUFFER NET_BUFFER, *PNET_BUFFER;
typedef struct _NET_BUFFER_LIST NET_BUFFER_LIST, *PNET_BUFFER_LIST;
typedef pthread_mutex_t NDIS_SPIN_LOCK;
typedef struct { pthread_mutex_t lock; pthread_cond_t zero; int active; int closing; } EX_RUNDOWN_REF;
static inline void NdisAllocateSpinLock(NDIS_SPIN_LOCK *p) { pthread_mutex_init(p, NULL); }
static inline void NdisFreeSpinLock(NDIS_SPIN_LOCK *p) { pthread_mutex_destroy(p); }
static inline void NdisAcquireSpinLock(NDIS_SPIN_LOCK *p) { pthread_mutex_lock(p); }
static inline void NdisReleaseSpinLock(NDIS_SPIN_LOCK *p) { pthread_mutex_unlock(p); }
static inline void ExInitializeRundownProtection(EX_RUNDOWN_REF *r) {
    pthread_mutex_init(&r->lock, NULL); pthread_cond_init(&r->zero, NULL); r->active=0; r->closing=0;
}
static inline int ExAcquireRundownProtection(EX_RUNDOWN_REF *r) {
    int ok; pthread_mutex_lock(&r->lock); ok=!r->closing; if (ok) ++r->active; pthread_mutex_unlock(&r->lock); return ok;
}
static inline void ExReleaseRundownProtection(EX_RUNDOWN_REF *r) {
    pthread_mutex_lock(&r->lock); if (--r->active == 0) pthread_cond_broadcast(&r->zero); pthread_mutex_unlock(&r->lock);
}
static inline void ExWaitForRundownProtectionRelease(EX_RUNDOWN_REF *r) {
    pthread_mutex_lock(&r->lock); r->closing=1; while (r->active) pthread_cond_wait(&r->zero,&r->lock); pthread_mutex_unlock(&r->lock);
}
void *KvpTestAllocate(size_t size);
void KvpTestFree(void *p);
#define ExAllocatePool2(flags,size,tag) ((void)(flags),(void)(tag),KvpTestAllocate(size))
#define ExFreePoolWithTag(p,tag) ((void)(tag),KvpTestFree(p))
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
#define NdisMoveMemory(d,s,n) memmove((d),(s),(n))
int KeGetCurrentIrql(void);
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc);
#define IoGetCurrentIrpStackLocation(i) (&(i)->stack)
void KvpTestComplete(PIRP irp);
#define IoCompleteRequest(i,n) ((void)(n), KvpTestComplete(i))
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE, NDIS_DEVICE_OBJECT_ATTRIBUTES *, PDEVICE_OBJECT *, NDIS_HANDLE *);
VOID NdisDeregisterDeviceEx(NDIS_HANDLE);
#endif
