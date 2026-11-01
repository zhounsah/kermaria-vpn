/* LAB_ONLY: persistent opaque PnP identity, not an authorization credential. */
#include "ndis_identity_lab.h"
#ifndef KVP_IDENTITY_TEST
#include <bcrypt.h>
#endif
#define KVP_INSTANCE_ID_SIZE 16u
typedef struct _KVP_INSTANCE_ID_VALUE {
    ULONG title_index, type, data_length;
    UCHAR data[KVP_INSTANCE_ID_SIZE];
} KVP_INSTANCE_ID_VALUE;
static BOOLEAN KvpInstanceIdNonzero(const UCHAR *id)
{
    ULONG i; UCHAR value = 0;
    for (i = 0; i < KVP_INSTANCE_ID_SIZE; ++i) value = (UCHAR)(value | id[i]);
    return (BOOLEAN)(value != 0);
}
static NTSTATUS KvpReadInstanceId(HANDLE key, PUNICODE_STRING name, UCHAR *id)
{
    KVP_INSTANCE_ID_VALUE value;
    ULONG bytes = 0;
    NTSTATUS result;
    RtlZeroMemory(&value, sizeof(value));
    result = ZwQueryValueKey(key, name, KeyValuePartialInformation, &value, sizeof(value), &bytes);
    if (!NT_SUCCESS(result)) return result;
    if (bytes != FIELD_OFFSET(KVP_INSTANCE_ID_VALUE, data) + KVP_INSTANCE_ID_SIZE ||
        value.type != REG_BINARY || value.data_length != KVP_INSTANCE_ID_SIZE ||
        !KvpInstanceIdNonzero(value.data)) return STATUS_DATA_ERROR;
    RtlCopyMemory(id, value.data, KVP_INSTANCE_ID_SIZE);
    return STATUS_SUCCESS;
}
NDIS_STATUS KvpAcquirePersistentInstanceId(NDIS_HANDLE adapter, PVOID context,
    KVP_INSTANCE_ID_RESERVE reserve, KVP_INSTANCE_ID_RELEASE release, UCHAR id[16])
{
    PDEVICE_OBJECT pdo = NULL;
    HANDLE key = NULL;
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"KermariaInstanceIdV1");
    UCHAR candidate[16] = {0}, check[16] = {0};
    NTSTATUS result;
    NDIS_STATUS status = NDIS_STATUS_FAILURE;
    BOOLEAN generated = FALSE, reserved = FALSE;
    if (!id || !adapter || !reserve || !release) return status;
    RtlZeroMemory(id, KVP_INSTANCE_ID_SIZE);
    NdisMGetDeviceProperty(adapter, &pdo, NULL, NULL, NULL, NULL);
    if (!pdo) return status;
    result = IoOpenDeviceRegistryKey(pdo, PLUGPLAY_REGKEY_DEVICE,
        KEY_QUERY_VALUE | KEY_SET_VALUE, &key);
    if (!NT_SUCCESS(result)) return status;
    result = KvpReadInstanceId(key, &name, candidate);
    if (result == STATUS_OBJECT_NAME_NOT_FOUND) {
        result = BCryptGenRandom(NULL, candidate, KVP_INSTANCE_ID_SIZE, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (!NT_SUCCESS(result) || !KvpInstanceIdNonzero(candidate)) goto done;
        generated = TRUE;
    } else if (!NT_SUCCESS(result)) goto done;
    status = reserve(context, candidate);
    if (status != NDIS_STATUS_SUCCESS) goto done;
    reserved = TRUE; status = NDIS_STATUS_FAILURE;
    if (generated) {
        result = ZwSetValueKey(key, &name, 0, REG_BINARY, candidate, KVP_INSTANCE_ID_SIZE);
        if (!NT_SUCCESS(result)) goto done;
        result = KvpReadInstanceId(key, &name, check);
        if (!NT_SUCCESS(result) || RtlCompareMemory(candidate, check, KVP_INSTANCE_ID_SIZE) != KVP_INSTANCE_ID_SIZE)
            goto done;
    }
    RtlCopyMemory(id, candidate, KVP_INSTANCE_ID_SIZE);
    status = NDIS_STATUS_SUCCESS;
done:
    if (reserved && status != NDIS_STATUS_SUCCESS) release(context, candidate);
    ZwClose(key);
    return status;
}
