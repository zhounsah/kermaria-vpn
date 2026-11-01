#include "kvp_instance_registry_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>

static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB old_entry, new_entry;
static pthread_mutex_t sync_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t sync_cond = PTHREAD_COND_INITIALIZER;
static int withdrawing, finished;
static void *withdraw(void *unused)
{
    (void)unused;
    pthread_mutex_lock(&sync_lock); withdrawing=1; pthread_cond_signal(&sync_cond); pthread_mutex_unlock(&sync_lock);
    assert(KvpInstanceWithdrawAndDrain(&registry, &old_entry) == NDIS_STATUS_SUCCESS);
    pthread_mutex_lock(&sync_lock); finished=1; pthread_cond_signal(&sync_cond); pthread_mutex_unlock(&sync_lock);
    return NULL;
}
int main(void)
{
    KVP_INSTANCE_ENTRY_LAB *reference;
    KVP_INSTANCE_ENTRY_LAB entries[KVP_INSTANCE_REGISTRY_CAPACITY];
    KVP_INSTANCE_ENTRY_LAB overflow_entry, exhausted_entry, reloaded_entry;
    ULONG i;
    int adapter_a, adapter_b;
    pthread_t thread;
    ULONG64 old_generation;
    assert(KvpInstanceRegistryInitialize(&registry, 0) == NDIS_STATUS_INVALID_DATA);
    assert(KvpInstanceRegistryInitialize(&registry, 0x1000) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&old_entry); KvpInstanceEntryInitialize(&new_entry);
    assert(KvpInstancePublish(&registry, &old_entry, 0, &adapter_a) == NDIS_STATUS_INVALID_DATA);
    assert(KvpInstancePublish(&registry, &old_entry, 7, &adapter_a) == NDIS_STATUS_SUCCESS);
    old_generation = old_entry.generation;
    assert(KvpInstancePublish(&registry, &new_entry, 7, &adapter_b) == NDIS_STATUS_NOT_ACCEPTED);
    assert(!KvpInstanceAcquire(&registry, 7, old_generation+1));
    reference = KvpInstanceAcquire(&registry, 7, old_generation);
    assert(reference == &old_entry && reference->adapter == &adapter_a);
    assert(pthread_create(&thread, NULL, withdraw, NULL) == 0);
    pthread_mutex_lock(&sync_lock); while (!withdrawing) pthread_cond_wait(&sync_cond, &sync_lock); pthread_mutex_unlock(&sync_lock);
    /* Wait until withdrawal removes publication; acquiring the registry lock
     * ensures the observation itself is synchronized with removal. */
    for (;;) {
        int published;
        NdisAcquireSpinLock(&registry.lock); published=old_entry.published; NdisReleaseSpinLock(&registry.lock);
        if (!published) break;
    }
    assert(!KvpInstanceAcquire(&registry, 7, old_generation));
    pthread_mutex_lock(&sync_lock); assert(!finished); pthread_mutex_unlock(&sync_lock);
    assert(KvpInstancePublish(&registry, &new_entry, 7, &adapter_b) == NDIS_STATUS_NOT_ACCEPTED);
    KvpInstanceRelease(reference);
    assert(pthread_join(thread, NULL) == 0 && finished);
    assert(KvpInstancePublish(&registry, &new_entry, 7, &adapter_b) == NDIS_STATUS_SUCCESS);
    assert(new_entry.generation != old_generation);
    assert(!KvpInstanceAcquire(&registry, 7, old_generation));
    assert(KvpInstancePublish(&registry, &old_entry, 8, &adapter_a) == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpInstanceWithdrawAndDrain(&registry, &new_entry) == NDIS_STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&registry, &new_entry) == NDIS_STATUS_NOT_ACCEPTED);
    for (i=0; i<KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KvpInstanceEntryInitialize(&entries[i]);
        assert(KvpInstancePublish(&registry, &entries[i], i+100, &adapter_a) == NDIS_STATUS_SUCCESS);
    }
    KvpInstanceEntryInitialize(&overflow_entry);
    assert(KvpInstancePublish(&registry, &overflow_entry, 999, &adapter_a) == NDIS_STATUS_NOT_ACCEPTED);
    for (i=0; i<KVP_INSTANCE_REGISTRY_CAPACITY; ++i)
        assert(KvpInstanceWithdrawAndDrain(&registry, &entries[i]) == NDIS_STATUS_SUCCESS);
    registry.next_generation = ~(ULONG64)0;
    assert(KvpInstancePublish(&registry, &overflow_entry, 999, &adapter_a) == NDIS_STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&registry, &overflow_entry) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&exhausted_entry);
    assert(KvpInstancePublish(&registry, &exhausted_entry, 1000, &adapter_b) == NDIS_STATUS_NOT_ACCEPTED);
    KvpInstanceRegistryDestroy(&registry);
    assert(KvpInstanceRegistryInitialize(&registry, 0x2000) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&reloaded_entry);
    assert(KvpInstancePublish(&registry, &reloaded_entry, 7, &adapter_a) == NDIS_STATUS_SUCCESS);
    assert(reloaded_entry.generation == 0x2000 && reloaded_entry.generation != old_generation);
    assert(!KvpInstanceAcquire(&registry, 7, old_generation));
    assert(KvpInstanceWithdrawAndDrain(&registry, &reloaded_entry) == NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: withdrawal blocks new references, drains acquired users, generations prevent stale lookup");
    return 0;
}
