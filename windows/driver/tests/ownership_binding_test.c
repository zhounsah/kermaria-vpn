#include "kvp_file_binding_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>

static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB instance_a, instance_b;
static KVP_FILE_BINDING_LAB first, second;
static pthread_mutex_t sync_lock = PTHREAD_MUTEX_INITIALIZER;
static int close_done, halt_done;
static void *close_file(void *unused)
{
    (void)unused;
    assert(KvpFileBindingClose(&first) == NDIS_STATUS_SUCCESS);
    pthread_mutex_lock(&sync_lock); close_done = 1; pthread_mutex_unlock(&sync_lock);
    return NULL;
}
static void *halt_instance(void *unused)
{
    (void)unused;
    assert(KvpInstanceWithdrawAndDrain(&registry, &instance_a) == NDIS_STATUS_SUCCESS);
    pthread_mutex_lock(&sync_lock); halt_done = 1; pthread_mutex_unlock(&sync_lock);
    return NULL;
}
int main(void)
{
    KVP_FILE_BINDING_LAB denied, stale, old_handle, current_handle, contender;
    KVP_INSTANCE_ENTRY_LAB instance_c, instance_d;
    KVP_INSTANCE_ENTRY_LAB *operation;
    ULONG64 generation;
    pthread_t close_thread, halt_thread;
    int adapter_a, adapter_b;
    assert(KvpInstanceRegistryInitialize(&registry, 0x1000) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance_a); KvpInstanceEntryInitialize(&instance_b);
    assert(KvpInstancePublish(&registry, &instance_a, 42, &adapter_a) == NDIS_STATUS_SUCCESS);
    generation = instance_a.generation;
    KvpFileBindingInitialize(&first, &registry); KvpFileBindingInitialize(&denied, &registry);
    assert(KvpFileBindingBind(&first, 42, generation) == NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingBind(&denied, 42, generation) == NDIS_STATUS_NOT_ACCEPTED);
    assert(!KvpFileBindingAcquire(&denied));
    operation = KvpFileBindingAcquire(&first);
    assert(operation == &instance_a && operation->adapter == &adapter_a);
    assert(pthread_create(&close_thread, NULL, close_file, NULL) == 0);
    assert(pthread_create(&halt_thread, NULL, halt_instance, NULL) == 0);
    for (;;) {
        int closed, published;
        NdisAcquireSpinLock(&first.lock); closed = first.closed; NdisReleaseSpinLock(&first.lock);
        NdisAcquireSpinLock(&registry.lock); published = instance_a.published; NdisReleaseSpinLock(&registry.lock);
        if (closed && !published) break;
        sched_yield();
    }
    assert(!KvpFileBindingAcquire(&first));
    assert(KvpInstancePublish(&registry, &instance_b, 42, &adapter_b) == NDIS_STATUS_NOT_ACCEPTED);
    pthread_mutex_lock(&sync_lock); assert(!close_done && !halt_done); pthread_mutex_unlock(&sync_lock);
    KvpFileBindingRelease(&first, operation);
    assert(pthread_join(close_thread, NULL) == 0);
    assert(pthread_join(halt_thread, NULL) == 0);
    assert(KvpInstancePublish(&registry, &instance_b, 42, &adapter_b) == NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&stale, &registry);
    assert(KvpFileBindingBind(&stale, 42, generation) == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpFileBindingBind(&stale, 42, instance_b.generation) == NDIS_STATUS_NOT_ACCEPTED);
    KvpFileBindingInitialize(&second, &registry);
    assert(KvpFileBindingBind(&second, 42, instance_b.generation) == NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingClose(&stale) == NDIS_STATUS_SUCCESS);
    operation = KvpFileBindingAcquire(&second);
    assert(operation == &instance_b && operation->adapter == &adapter_b);
    KvpFileBindingRelease(&second, operation);
    assert(KvpFileBindingClose(&second) == NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingClose(&denied) == NDIS_STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&registry, &instance_b) == NDIS_STATUS_SUCCESS);
    /* An idle open file must not hold Halt hostage; closing it after PnP
     * replacement cannot release the new generation's claim. */
    KvpInstanceEntryInitialize(&instance_c); KvpInstanceEntryInitialize(&instance_d);
    assert(KvpInstancePublish(&registry, &instance_c, 55, &adapter_a) == NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&old_handle, &registry);
    assert(KvpFileBindingBind(&old_handle, 55, instance_c.generation) == NDIS_STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&registry, &instance_c) == NDIS_STATUS_SUCCESS);
    assert(KvpInstancePublish(&registry, &instance_d, 55, &adapter_b) == NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&current_handle, &registry);
    assert(KvpFileBindingBind(&current_handle, 55, instance_d.generation) == NDIS_STATUS_SUCCESS);
    assert(!KvpFileBindingAcquire(&old_handle));
    assert(KvpFileBindingClose(&old_handle) == NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&contender, &registry);
    assert(KvpFileBindingBind(&contender, 55, instance_d.generation) == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpFileBindingClose(&contender) == NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingClose(&current_handle) == NDIS_STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&registry, &instance_d) == NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&first); KvpFileBindingDestroy(&second);
    KvpFileBindingDestroy(&denied); KvpFileBindingDestroy(&stale);
    KvpFileBindingDestroy(&old_handle); KvpFileBindingDestroy(&current_handle);
    KvpFileBindingDestroy(&contender);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: exclusive binding, concurrent close/halt, stale generation and temporary references");
    return 0;
}
