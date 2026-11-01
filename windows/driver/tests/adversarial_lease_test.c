/* LAB_ONLY: fake clock, pthread and fake NDIS. No data authorization, real
 * timer, real kernel token, IOCTL or signed policy is exercised here. */
#include "kvp_session_lease_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#define THREADS 16
static atomic_uint_fast64_t ticks;
static atomic_int go;
static KVP_FILE_BINDING_LAB file;
static KVP_SESSION_LEASE_LAB leases[THREADS];
static UCHAR id[16] = {1}, mac[6] = {2,0,0,0,0,1}, org[16] = {2}, nonce[16] = {3};
static ULONG64 old_deadline;
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc = 1; return atomic_load(&ticks); }
typedef struct { int index; NDIS_STATUS status; ULONG64 deadline; } WORK;
static void *initialize(void *p)
{
    WORK *work = p; while (!atomic_load(&go)) sched_yield();
    work->status = KvpSessionLeaseInitialize(&leases[work->index], &file); return NULL;
}
static void *renew(void *p)
{
    WORK *work = p; while (!atomic_load(&go)) sched_yield();
    work->deadline = 123;
    work->status = KvpSessionLeaseRenew(&leases[work->index], nonce, old_deadline,
                                        KVP_LEASE_MIN_TICKS, &work->deadline);
    return NULL;
}
static void *revoke(void *p) { KvpSessionLeaseRevoke((KVP_SESSION_LEASE_LAB *)p); return NULL; }
static int all_zero(const void *p, size_t length)
{
    const UCHAR *bytes = p; size_t i;
    for (i = 0; i < length; ++i) if (bytes[i]) return 0;
    return 1;
}
int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry; KVP_INSTANCE_ENTRY_LAB entry;
    KVP_FILE_BINDING_LAB other, restarted, third;
    KVP_SESSION_LEASE_LAB wrong, after, rollback, revoked;
    KVP_SESSION_SNAPSHOT_LAB snapshot;
    pthread_t threads[THREADS], revoker; WORK work[THREADS];
    KVP_INSTANCE_ENTRY_LAB *ongoing;
    ULONG64 deadline, advanced; int adapter, winner = -1, wins = 0, i;
    UCHAR stale_nonce[16] = {4};
    assert(KvpInstanceRegistryInitialize(&registry, 10) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry, &entry, 42, &adapter, id, mac) == NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&file, &registry); KvpFileBindingInitialize(&other, &registry);
    assert(KvpFileBindingBind(&file, 42, entry.generation) == NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingBind(&other, 42, entry.generation) == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionLeaseInitialize(&wrong, &other) == NDIS_STATUS_NOT_ACCEPTED);
    for (i = 0; i < THREADS; ++i) {
        work[i].index = i;
        assert(pthread_create(&threads[i], NULL, initialize, &work[i]) == 0);
    }
    atomic_store(&go, 1);
    for (i = 0; i < THREADS; ++i) {
        assert(pthread_join(threads[i], NULL) == 0);
        if (work[i].status == NDIS_STATUS_SUCCESS) { ++wins; winner = i; }
        else assert(work[i].status == NDIS_STATUS_NOT_ACCEPTED);
    }
    assert(wins == 1 && winner >= 0);
    atomic_store(&ticks, 100);
    assert(KvpSessionLeaseAdmit(&leases[winner], id, mac, 42, entry.generation,
        org, nonce, KVP_LEASE_MIN_TICKS, &deadline) == NDIS_STATUS_SUCCESS);
    /* A frozen clock cannot prove wall-clock expiration; repeated observations
     * stay valid, while a non-extending renewal is refused. */
    for (i = 0; i < 100; ++i)
        assert(KvpSessionLeaseInspect(&leases[winner], &snapshot) == NDIS_STATUS_SUCCESS && snapshot.deadline == deadline);
    assert(KvpSessionLeaseRenew(&leases[winner], nonce, deadline, KVP_LEASE_MIN_TICKS, &advanced) == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionLeaseRenew(&leases[winner], stale_nonce, deadline, KVP_LEASE_MAX_TICKS, &advanced) == NDIS_STATUS_NOT_ACCEPTED);
    old_deadline = deadline; atomic_store(&ticks, 101); atomic_store(&go, 0); wins = 0;
    for (i = 0; i < THREADS; ++i) {
        work[i].index = winner; assert(pthread_create(&threads[i], NULL, renew, &work[i]) == 0);
    }
    atomic_store(&go, 1);
    for (i = 0; i < THREADS; ++i) {
        assert(pthread_join(threads[i], NULL) == 0);
        if (work[i].status == NDIS_STATUS_SUCCESS) { ++wins; advanced = work[i].deadline; }
        else { assert(work[i].status == NDIS_STATUS_NOT_ACCEPTED); assert(work[i].deadline == 0); }
    }
    assert(wins == 1 && advanced == deadline + 1);
    assert(KvpSessionLeaseRenew(&leases[winner], nonce, deadline, KVP_LEASE_MAX_TICKS, &deadline) == NDIS_STATUS_NOT_ACCEPTED && deadline == 0);
    atomic_store(&ticks, advanced - 1);
    assert(KvpSessionLeaseInspect(&leases[winner], &snapshot) == NDIS_STATUS_SUCCESS);
    atomic_store(&ticks, advanced);
    memset(&snapshot, 0xa5, sizeof(snapshot));
    assert(KvpSessionLeaseInspect(&leases[winner], &snapshot) == NDIS_STATUS_NOT_ACCEPTED && all_zero(&snapshot, sizeof(snapshot)));
    assert(KvpSessionLeaseInitialize(&after, &file) == NDIS_STATUS_NOT_ACCEPTED);
    KvpSessionLeaseRevoke(&leases[winner]); KvpSessionLeaseDestroy(&leases[winner]);
    assert(KvpSessionLeaseInitialize(&after, &file) == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpFileBindingClose(&file) == NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingClose(&other) == NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&file); KvpFileBindingDestroy(&other);

    /* Regression permanently seals the new handle's lease. */
    KvpFileBindingInitialize(&restarted, &registry);
    assert(KvpFileBindingBind(&restarted, 42, entry.generation) == NDIS_STATUS_SUCCESS);
    assert(KvpSessionLeaseInitialize(&rollback, &restarted) == NDIS_STATUS_SUCCESS);
    atomic_store(&ticks, 500);
    assert(KvpSessionLeaseAdmit(&rollback, id, mac, 42, entry.generation, org, nonce, KVP_LEASE_MIN_TICKS, &deadline) == NDIS_STATUS_SUCCESS);
    atomic_store(&ticks, 499);
    assert(KvpSessionLeaseInspect(&rollback, &snapshot) == NDIS_STATUS_NOT_ACCEPTED);
    atomic_store(&ticks, 501);
    assert(KvpSessionLeaseRenew(&rollback, nonce, deadline, KVP_LEASE_MAX_TICKS, &advanced) == NDIS_STATUS_NOT_ACCEPTED);
    KvpSessionLeaseRevoke(&rollback); KvpSessionLeaseDestroy(&rollback);
    assert(KvpFileBindingClose(&restarted) == NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&restarted);
    KvpFileBindingInitialize(&third, &registry);
    assert(KvpFileBindingBind(&third, 42, entry.generation) == NDIS_STATUS_SUCCESS);
    assert(KvpSessionLeaseInitialize(&revoked, &third) == NDIS_STATUS_SUCCESS);
    atomic_store(&ticks, 700);
    assert(KvpSessionLeaseAdmit(&revoked, id, mac, 42, entry.generation, org, nonce, KVP_LEASE_MIN_TICKS, &deadline) == NDIS_STATUS_SUCCESS);
    /* Revoke itself does not drain a separately acquired instance reference. */
    ongoing = KvpFileBindingAcquire(&third); assert(ongoing == &entry);
    assert(pthread_create(&revoker, NULL, revoke, &revoked) == 0 && pthread_join(revoker, NULL) == 0);
    assert(KvpSessionLeaseInspect(&revoked, &snapshot) == NDIS_STATUS_NOT_ACCEPTED);
    KvpFileBindingRelease(&third, ongoing);
    KvpSessionLeaseDestroy(&revoked);
    assert(KvpFileBindingClose(&third) == NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&third);
    assert(KvpInstanceWithdrawAndDrain(&registry, &entry) == NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: courses, échéance et horloge du bail simulées ; aucun effet data testé"); return 0;
}
