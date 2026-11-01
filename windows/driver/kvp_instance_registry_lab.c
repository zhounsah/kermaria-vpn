/* LAB_ONLY; no external publication or control device dependency. */
#include "kvp_instance_registry_lab.h"

NDIS_STATUS KvpInstanceRegistryInitialize(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 initial_generation)
{
    if (registry == NULL || initial_generation == 0) return NDIS_STATUS_INVALID_DATA;
    NdisZeroMemory(registry, sizeof(*registry));
    NdisAllocateSpinLock(&registry->lock);
    registry->next_generation = initial_generation;
    return NDIS_STATUS_SUCCESS;
}
VOID KvpInstanceRegistryDestroy(KVP_INSTANCE_REGISTRY_LAB *registry)
{
    NdisFreeSpinLock(&registry->lock);
}
VOID KvpInstanceEntryInitialize(KVP_INSTANCE_ENTRY_LAB *entry)
{
    NdisZeroMemory(entry, sizeof(*entry));
    ExInitializeRundownProtection(&entry->users);
}
NDIS_STATUS KvpInstancePublish(KVP_INSTANCE_REGISTRY_LAB *registry,
    KVP_INSTANCE_ENTRY_LAB *entry, ULONG64 luid, PVOID adapter)
{
    ULONG i, vacant = KVP_INSTANCE_REGISTRY_CAPACITY;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!registry || !entry || !luid || !adapter) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&registry->lock);
    if (entry->published || entry->generation || !registry->next_generation) goto done;
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        if (!registry->entries[i]) vacant = i;
        else if (registry->entries[i]->luid == luid) goto done;
    }
    if (vacant == KVP_INSTANCE_REGISTRY_CAPACITY) goto done;
    entry->luid = luid;
    entry->adapter = adapter;
    entry->generation = registry->next_generation++;
    entry->published = 1;
    registry->entries[vacant] = entry;
    status = NDIS_STATUS_SUCCESS;
done:
    NdisReleaseSpinLock(&registry->lock);
    return status;
}
KVP_INSTANCE_ENTRY_LAB *KvpInstanceAcquire(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation)
{
    ULONG i;
    KVP_INSTANCE_ENTRY_LAB *result = NULL;
    if (!registry || !luid || !generation) return NULL;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->published && entry->luid == luid && entry->generation == generation) {
            if (ExAcquireRundownProtection(&entry->users)) result = entry;
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    return result;
}
VOID KvpInstanceRelease(KVP_INSTANCE_ENTRY_LAB *entry)
{
    ExReleaseRundownProtection(&entry->users);
}
NDIS_STATUS KvpInstanceQueryGeneration(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 *generation)
{
    ULONG i;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!registry || !luid || !generation) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->published && entry->luid == luid) {
            *generation = entry->generation;
            status = NDIS_STATUS_SUCCESS;
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    return status;
}
NDIS_STATUS KvpInstanceClaim(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID claimant)
{
    ULONG i;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!registry || !luid || !generation || !claimant) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->published && entry->luid == luid && entry->generation == generation) {
            if (!entry->claimant) { entry->claimant = claimant; status = NDIS_STATUS_SUCCESS; }
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    return status;
}
KVP_INSTANCE_ENTRY_LAB *KvpInstanceAcquireClaim(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID claimant)
{
    ULONG i;
    KVP_INSTANCE_ENTRY_LAB *result = NULL;
    if (!registry || !luid || !generation || !claimant) return NULL;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->published && entry->luid == luid &&
            entry->generation == generation && entry->claimant == claimant) {
            if (ExAcquireRundownProtection(&entry->users)) result = entry;
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    return result;
}
VOID KvpInstanceReleaseClaim(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID claimant)
{
    ULONG i;
    if (!registry || !luid || !generation || !claimant) return;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->luid == luid && entry->generation == generation && entry->claimant == claimant) {
            entry->claimant = NULL;
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
}
NDIS_STATUS KvpInstanceWithdrawAndDrain(KVP_INSTANCE_REGISTRY_LAB *registry,
    KVP_INSTANCE_ENTRY_LAB *entry)
{
    ULONG i;
    int found = 0;
    if (!registry || !entry) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        if (registry->entries[i] == entry && entry->published) {
            entry->published = 0;
            found = 1;
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    if (!found) return NDIS_STATUS_NOT_ACCEPTED;
    ExWaitForRundownProtectionRelease(&entry->users);
    NdisAcquireSpinLock(&registry->lock);
    registry->entries[i] = NULL;
    NdisReleaseSpinLock(&registry->lock);
    return NDIS_STATUS_SUCCESS;
}
