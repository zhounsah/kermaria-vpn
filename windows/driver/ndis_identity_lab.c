/* LAB_ONLY: persistent per-device candidate, unvalidated in a real NDIS runtime. */
#include "ndis_identity_lab.h"
#ifndef KVP_IDENTITY_TEST
#include <bcrypt.h>
#endif

#define KVP_MAC_SIZE 6u
/* A fixed-size, naturally aligned KEY_VALUE_PARTIAL_INFORMATION output buffer. */
typedef struct _KVP_ID_VALUE {
    ULONG title_index;
    ULONG type;
    ULONG data_length;
    UCHAR data[KVP_MAC_SIZE];
} KVP_ID_VALUE;

static NTSTATUS KvpReadIdentity(HANDLE key, PUNICODE_STRING name, UCHAR mac[6])
{
    KVP_ID_VALUE value;
    ULONG bytes = 0, i;
    UCHAR nonzero = 0;
    NTSTATUS status;
    RtlZeroMemory(&value, sizeof(value));
    status = ZwQueryValueKey(key, name, KeyValuePartialInformation, &value,
                             sizeof(value), &bytes);
    if (!NT_SUCCESS(status)) return status;
    if (bytes != FIELD_OFFSET(KVP_ID_VALUE, data) + KVP_MAC_SIZE ||
        value.type != REG_BINARY || value.data_length != KVP_MAC_SIZE ||
        (value.data[0] & 1u) != 0u) return STATUS_DATA_ERROR;
    for (i = 0; i < KVP_MAC_SIZE; ++i) nonzero = (UCHAR)(nonzero | value.data[i]);
    if (!nonzero) return STATUS_DATA_ERROR;
    RtlCopyMemory(mac, value.data, KVP_MAC_SIZE);
    return STATUS_SUCCESS;
}

NDIS_STATUS KvpAcquirePersistentIdentity(NDIS_HANDLE adapter, PVOID context,
    KVP_IDENTITY_RESERVE reserve, KVP_IDENTITY_RELEASE release, UCHAR mac[6])
{
    PDEVICE_OBJECT pdo = NULL;
    HANDLE key = NULL;
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"KermariaIdentityV1");
    UCHAR candidate[6] = {0}, check[6] = {0};
    NTSTATUS result;
    NDIS_STATUS status = NDIS_STATUS_FAILURE;
    BOOLEAN generated = FALSE, reserved = FALSE;
    if (mac == NULL || adapter == NULL || reserve == NULL || release == NULL)
        return NDIS_STATUS_FAILURE;
    RtlZeroMemory(mac, KVP_MAC_SIZE);
    NdisMGetDeviceProperty(adapter, &pdo, NULL, NULL, NULL, NULL);
    if (pdo == NULL) return status;
    result = IoOpenDeviceRegistryKey(pdo, PLUGPLAY_REGKEY_DEVICE,
                                     KEY_QUERY_VALUE | KEY_SET_VALUE, &key);
    if (!NT_SUCCESS(result)) return status;
    result = KvpReadIdentity(key, &name, candidate);
    if (result == STATUS_OBJECT_NAME_NOT_FOUND) {
        result = BCryptGenRandom(NULL, candidate, KVP_MAC_SIZE,
                                  BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (!NT_SUCCESS(result)) goto done;
        candidate[0] = (UCHAR)((candidate[0] & 0xfcu) | 2u);
        generated = TRUE;
    } else if (!NT_SUCCESS(result)) goto done;
    status = reserve(context, candidate);
    if (status != NDIS_STATUS_SUCCESS) goto done;
    reserved = TRUE;
    status = NDIS_STATUS_FAILURE;
    if (generated) {
        result = ZwSetValueKey(key, &name, 0, REG_BINARY, candidate, KVP_MAC_SIZE);
        if (!NT_SUCCESS(result)) goto done;
        result = KvpReadIdentity(key, &name, check);
        if (!NT_SUCCESS(result) || RtlCompareMemory(candidate, check, KVP_MAC_SIZE) != KVP_MAC_SIZE)
            goto done;
    }
    RtlCopyMemory(mac, candidate, KVP_MAC_SIZE);
    status = NDIS_STATUS_SUCCESS;
done:
    if (reserved && status != NDIS_STATUS_SUCCESS) release(context, candidate);
    ZwClose(key);
    return status;
}
