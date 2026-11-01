#include "kvp_instance_registry_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>

/* pthread rundown is a model, not a WDK implementation or a PnP test. */
#define READERS 16
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB old_entry, replacement;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static unsigned held, done;
static int release_readers, withdraw_finished;
static ULONG64 old_generation;
static int old_adapter, new_adapter;

static void *reader(void *unused)
{
    KVP_INSTANCE_ENTRY_LAB *reference;
    (void)unused;
    reference = KvpInstanceAcquire(&registry, 7, old_generation);
    assert(reference == &old_entry && reference->adapter == &old_adapter);
    assert(pthread_mutex_lock(&lock) == 0);
    ++held;
    assert(pthread_cond_broadcast(&cond) == 0);
    while (!release_readers) assert(pthread_cond_wait(&cond, &lock) == 0);
    assert(pthread_mutex_unlock(&lock) == 0);
    /* Data must still be valid while withdrawal is waiting for this user. */
    assert(reference->generation == old_generation && reference->adapter == &old_adapter);
    KvpInstanceRelease(reference);
    assert(pthread_mutex_lock(&lock) == 0);
    ++done;
    assert(pthread_cond_broadcast(&cond) == 0);
    assert(pthread_mutex_unlock(&lock) == 0);
    return NULL;
}

static void *withdraw(void *unused)
{
    (void)unused;
    assert(KvpInstanceWithdrawAndDrain(&registry, &old_entry) == NDIS_STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock) == 0);
    withdraw_finished = 1;
    assert(pthread_cond_broadcast(&cond) == 0);
    assert(pthread_mutex_unlock(&lock) == 0);
    return NULL;
}

static void run_round(void)
{
    pthread_t threads[READERS], withdrawal;
    KVP_INSTANCE_ENTRY_LAB *reference;
    unsigned i;
    held = done = 0;
    release_readers = withdraw_finished = 0;
    assert(KvpInstanceRegistryInitialize(&registry, 0x1000) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&old_entry);
    KvpInstanceEntryInitialize(&replacement);
    assert(KvpInstancePublish(&registry, &old_entry, 7, &old_adapter) == NDIS_STATUS_SUCCESS);
    old_generation = old_entry.generation;
    for (i = 0; i < READERS; ++i) assert(pthread_create(&threads[i], NULL, reader, NULL) == 0);
    assert(pthread_mutex_lock(&lock) == 0);
    while (held != READERS) assert(pthread_cond_wait(&cond, &lock) == 0);
    assert(pthread_mutex_unlock(&lock) == 0);
    assert(pthread_create(&withdrawal, NULL, withdraw, NULL) == 0);
    for (;;) {
        int published;
        NdisAcquireSpinLock(&registry.lock);
        published = old_entry.published;
        NdisReleaseSpinLock(&registry.lock);
        if (!published) break;
        sched_yield();
    }
    for (i = 0; i < 100; ++i) assert(!KvpInstanceAcquire(&registry, 7, old_generation));
    assert(pthread_mutex_lock(&lock) == 0);
    assert(!withdraw_finished && done == 0);
    assert(pthread_mutex_unlock(&lock) == 0);
    /* An old admitted user keeps the LUID reserved through the whole drain. */
    assert(KvpInstancePublish(&registry, &replacement, 7, &new_adapter) == NDIS_STATUS_NOT_ACCEPTED);
    assert(pthread_mutex_lock(&lock) == 0);
    release_readers = 1;
    assert(pthread_cond_broadcast(&cond) == 0);
    assert(pthread_mutex_unlock(&lock) == 0);
    for (i = 0; i < READERS; ++i) assert(pthread_join(threads[i], NULL) == 0);
    assert(pthread_join(withdrawal, NULL) == 0);
    assert(done == READERS && withdraw_finished);
    assert(KvpInstancePublish(&registry, &replacement, 7, &new_adapter) == NDIS_STATUS_SUCCESS);
    assert(replacement.generation != old_generation);
    assert(!KvpInstanceAcquire(&registry, 7, old_generation));
    reference = KvpInstanceAcquire(&registry, 7, replacement.generation);
    assert(reference == &replacement && reference->adapter == &new_adapter);
    KvpInstanceRelease(reference);
    assert(KvpInstanceWithdrawAndDrain(&registry, &replacement) == NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    /* The model represents rundown with pthread primitives, unlike Windows. */
    assert(pthread_cond_destroy(&old_entry.users.zero) == 0);
    assert(pthread_mutex_destroy(&old_entry.users.lock) == 0);
    assert(pthread_cond_destroy(&replacement.users.zero) == 0);
    assert(pthread_mutex_destroy(&replacement.users.lock) == 0);
}

int main(void)
{
    unsigned i;
    for (i = 0; i < 25; ++i) run_round();
    puts("LAB_ONLY: retrait avec 16 lecteurs et remplacement de generation, 25 cycles avec doublures");
    return 0;
}
