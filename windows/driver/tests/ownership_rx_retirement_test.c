/* LAB_ONLY retirement + real registry code with pthread NDIS stubs. */
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sched.h>
#include <stdatomic.h>
#include "kvp_rx_retirement_lab.h"
#include "kvp_session_lease_lab.h"
int KeGetCurrentIrql(void) { return 0; }
/* No live data admission in this ownership-only test fixture. */
BOOLEAN KvpSessionLeaseCurrentForData(KVP_SESSION_LEASE_LAB *lease, const KVP_INSTANCE_ENTRY_LAB *entry)
{ (void)lease; (void)entry; return 0; }
static KVP_RX_RETIREMENT_LAB owner;
static pthread_barrier_t gate;
static KVP_RX_RETIREMENT_TICKET active;
static KVP_INSTANCE_REGISTRY_LAB *withdraw_registry;
static KVP_INSTANCE_ENTRY_LAB *withdraw_entry;
static atomic_int withdraw_done;
static void *withdraw_instance(void *unused)
{
    (void)unused;
    assert(KvpInstanceWithdrawAndDrain(withdraw_registry,withdraw_entry)==NDIS_STATUS_SUCCESS);
    atomic_store(&withdraw_done,1);
    return NULL;
}
static void *end_effect(void *unused)
{
    (void)unused;
    pthread_barrier_wait(&gate);
    pthread_barrier_wait(&gate);
    assert(KvpRxRetirementRelease(&owner,&active)==NDIS_STATUS_SUCCESS);
    return NULL;
}
int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry;
    KVP_INSTANCE_ENTRY_LAB entry;
    KVP_RX_RETIREMENT_TICKET staged, ready, stale;
    KVP_RX_RETIREMENT_WORKER_TICKET worker_ref;
    UCHAR frame[60]={1}, out[1514], id[16]={1}, mac[6]={2,0,0,0,0,1};
    ULONG length; int adapter, claimant_a, claimant_b; pthread_t worker;
    assert(KvpInstanceRegistryInitialize(&registry,10)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    entry.candidate_paused=0; /* test fixture: NDIS Restart, no data activation */
    assert(KvpInstanceClaim(&registry,42,entry.generation,&claimant_a)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementInitialize(&owner,&registry,42,entry.generation,&claimant_a)==NDIS_STATUS_SUCCESS);
    {
        KVP_RX_RETIREMENT_LAB other;
        assert(KvpRxRetirementInitialize(&other,&registry,42,entry.generation,&claimant_a)==NDIS_STATUS_NOT_ACCEPTED);
    }
    assert(KvpRxRetirementStage(&owner,frame,60,&ready)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementWorkerAcquire(&owner,&worker_ref)==NDIS_STATUS_SUCCESS);
    {
        KVP_RX_RETIREMENT_WORKER_TICKET wrong = worker_ref;
        ++wrong.serial;
        assert(KvpRxRetirementCommit(&owner,&ready,&wrong)==NDIS_STATUS_NOT_ACCEPTED);
        assert(KvpRxRetirementCommit(&owner,&ready,&worker_ref)==NDIS_STATUS_NOT_ACCEPTED);
        assert(KvpRxRetirementStage(&owner,frame,60,&ready)==NDIS_STATUS_SUCCESS);
    }
    assert(KvpRxRetirementCommit(&owner,&ready,&worker_ref)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementTake(&owner,out,sizeof(out),&length,&worker_ref,&active)==NDIS_STATUS_SUCCESS && length==60);
    assert(KvpRxRetirementWorkerRelease(&owner,&worker_ref)==NDIS_STATUS_NOT_ACCEPTED);
    stale=active;
    {
        KVP_RX_RETIREMENT_TICKET foreign = active;
        foreign.owner = (KVP_RX_RETIREMENT_LAB *)&registry;
        assert(KvpRxRetirementRelease(&owner,&foreign)==NDIS_STATUS_INVALID_DATA);
    }
    assert(KvpRxRetirementStage(&owner,frame,60,&staged)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementDiscard(&owner,&staged)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementStage(&owner,frame,60,&staged)==NDIS_STATUS_SUCCESS);
    assert(!pthread_barrier_init(&gate,NULL,2));
    assert(!pthread_create(&worker,NULL,end_effect,NULL));
    pthread_barrier_wait(&gate);
    KvpRxRetirementSeal(&owner);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_SEALED);
    assert(KvpRxRetirementCommit(&owner,&staged,&worker_ref)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpInstanceClaim(&registry,42,entry.generation,&claimant_b)==NDIS_STATUS_NOT_ACCEPTED);
    pthread_barrier_wait(&gate);
    assert(!pthread_join(worker,NULL));
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_SEALED);
    assert(KvpRxRetirementWorkerRelease(&owner,&worker_ref)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_DONE);
    assert(KvpRxRetirementRelease(&owner,&active)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpInstanceClaim(&registry,42,entry.generation,&claimant_b)==NDIS_STATUS_SUCCESS);
    KvpRxRetirementSeal(&owner); /* cannot release new claim */
    assert(KvpInstanceAcquireClaim(&registry,42,entry.generation,&claimant_a)==NULL);
    {
        KVP_INSTANCE_ENTRY_LAB *pin = KvpInstanceAcquireClaim(&registry,42,entry.generation,&claimant_b);
        assert(pin); KvpInstanceRelease(pin);
    }
    assert(!pthread_barrier_destroy(&gate));
    KvpRxRetirementDestroy(&owner);
    KvpInstanceReleaseClaim(&registry,42,entry.generation,&claimant_b);
    /* Concurrent Halt-like withdrawal waits for the already acquired pin. */
    assert(KvpInstanceClaim(&registry,42,entry.generation,&claimant_a)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementInitialize(&owner,&registry,42,entry.generation,&claimant_a)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementStage(&owner,frame,60,&ready)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementWorkerAcquire(&owner,&worker_ref)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementCommit(&owner,&ready,&worker_ref)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementTake(&owner,out,sizeof(out),&length,&worker_ref,&active)==NDIS_STATUS_SUCCESS);
    assert(active.owner==stale.owner && active.incarnation!=stale.incarnation);
    assert(KvpRxRetirementRelease(&owner,&stale)==NDIS_STATUS_NOT_ACCEPTED);
    withdraw_registry=&registry; withdraw_entry=&entry; atomic_init(&withdraw_done,0);
    assert(!pthread_create(&worker,NULL,withdraw_instance,NULL));
    for (;;) {
        int closing;
        pthread_mutex_lock(&entry.users.lock);
        closing=entry.users.closing;
        pthread_mutex_unlock(&entry.users.lock);
        if (closing) break;
        sched_yield();
    }
    assert(!atomic_load(&withdraw_done));
    KvpRxRetirementSeal(&owner);
    assert(!atomic_load(&withdraw_done));
    assert(KvpRxRetirementRelease(&owner,&active)==NDIS_STATUS_SUCCESS);
    assert(!atomic_load(&withdraw_done));
    assert(KvpRxRetirementWorkerRelease(&owner,&worker_ref)==NDIS_STATUS_SUCCESS);
    assert(!pthread_join(worker,NULL));
    assert(atomic_load(&withdraw_done));
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&owner);
    KvpInstanceRegistryDestroy(&registry);
    /* Stage alone is independent of the adapter pin and must not block Halt. */
    assert(KvpInstanceRegistryInitialize(&registry,100)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    entry.candidate_paused=0;
    assert(KvpInstanceClaim(&registry,42,entry.generation,&claimant_a)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementInitialize(&owner,&registry,42,entry.generation,&claimant_a)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementStage(&owner,frame,60,&staged)==NDIS_STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementWorkerAcquire(&owner,&worker_ref)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxRetirementCommit(&owner,&staged,NULL)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxRetirementStage(&owner,frame,60,&staged)==NDIS_STATUS_SUCCESS);
    KvpRxRetirementSeal(&owner);
    assert(KvpRxRetirementDiscard(&owner,&staged)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&owner);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: stage survives withdrawal, worker pin drains, claims remain isolated");
    return 0;
}
