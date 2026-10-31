#ifndef KVP_IDENTITY_WDK_STUB_H
#define KVP_IDENTITY_WDK_STUB_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <wchar.h>
typedef uint8_t UCHAR; typedef uint32_t ULONG; typedef int32_t NTSTATUS; typedef int32_t NDIS_STATUS; typedef void VOID; typedef void *PVOID; typedef void *HANDLE; typedef void *NDIS_HANDLE; typedef void *PDEVICE_OBJECT; typedef unsigned char BOOLEAN;
typedef struct { unsigned short Length, MaximumLength; const wchar_t *Buffer; } UNICODE_STRING, *PUNICODE_STRING;
#define RTL_CONSTANT_STRING(x) {sizeof(x)-sizeof(wchar_t), sizeof(x), x}
#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xc0000034u)
#define STATUS_DATA_ERROR ((NTSTATUS)0xc000003eu)
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xc0000023u)
#define STATUS_UNSUCCESSFUL ((NTSTATUS)0xc0000001u)
#define NT_SUCCESS(x) ((x)>=0)
#define NDIS_STATUS_SUCCESS 0
#define NDIS_STATUS_FAILURE ((NDIS_STATUS)0xc0000001u)
#define PLUGPLAY_REGKEY_DEVICE 1
#define KEY_QUERY_VALUE 1
#define KEY_SET_VALUE 2
#define REG_BINARY 3
#define KeyValuePartialInformation 2
#define BCRYPT_USE_SYSTEM_PREFERRED_RNG 2
#define FIELD_OFFSET(t,f) offsetof(t,f)
#define RtlZeroMemory(p,n) memset(p,0,n)
#define RtlCopyMemory(d,s,n) memcpy(d,s,n)
#define RtlCompareMemory(a,b,n) (memcmp(a,b,n)==0 ? (n) : 0)
#define TRUE 1
#define FALSE 0
VOID NdisMGetDeviceProperty(NDIS_HANDLE,PDEVICE_OBJECT *,PVOID,PVOID,PVOID,PVOID);
NTSTATUS IoOpenDeviceRegistryKey(PDEVICE_OBJECT,ULONG,ULONG,HANDLE *);
NTSTATUS ZwQueryValueKey(HANDLE,PUNICODE_STRING,int,PVOID,ULONG,ULONG *);
NTSTATUS ZwSetValueKey(HANDLE,PUNICODE_STRING,ULONG,ULONG,PVOID,ULONG);
NTSTATUS ZwClose(HANDLE);
NTSTATUS BCryptGenRandom(PVOID,UCHAR *,ULONG,ULONG);
#endif
