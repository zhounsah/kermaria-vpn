#include "../kvp_instance_registry_lab.h"
#include <assert.h>
#include <stdio.h>
int main(void) {
    KVP_INSTANCE_REGISTRY_LAB reg;
    KVP_INSTANCE_ENTRY_LAB first, second;
    int adapter_a = 1, adapter_b = 2;
    UCHAR id_a[16] = {1}, id_b[16] = {2};
    UCHAR mac_global[6] = {0, 0xFF, 0x4B, 0xE5, 0xD8, 0xFC};
    UCHAR mac_other[6] = {0xAC, 0x12, 0x34, 0x56, 0x78, 0x9A};
    UCHAR mac_zero[6] = {0};
    UCHAR mac_multicast[6] = {1, 0, 0, 0, 0, 1};
    assert(KvpInstanceRegistryInitialize(&reg, 8) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&first); KvpInstanceEntryInitialize(&second);
    assert(KvpInstancePublishWithIdentity(&reg, &first, 10, &adapter_a, id_a, mac_global) == NDIS_STATUS_SUCCESS);
    assert(KvpInstancePublishWithIdentity(&reg, &second, 11, &adapter_b, id_b, mac_zero) == NDIS_STATUS_INVALID_DATA);
    assert(KvpInstancePublishWithIdentity(&reg, &second, 11, &adapter_b, id_b, mac_multicast) == NDIS_STATUS_INVALID_DATA);
    assert(KvpInstancePublishWithIdentity(&reg, &second, 11, &adapter_b, id_b, mac_global) == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpInstancePublishWithIdentity(&reg, &second, 11, &adapter_b, id_b, mac_other) == NDIS_STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&reg, &first) == NDIS_STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&reg, &second) == NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&reg);
    puts("PASS registry global/local unicast, zero/multicast/duplicate refusal (stubs)");
    return 0;
}
