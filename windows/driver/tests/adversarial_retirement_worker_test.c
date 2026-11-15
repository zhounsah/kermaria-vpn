/* LAB_ONLY: worker scheduling and adapter counter below are test doubles.
 * No IoWorkItem, FILE_OBJECT, actual Pause/Halt or NDIS call is exercised. */
#include "kvp_rx_retirement_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include "kvp_session_lease_lab.h"
/* Ownership-only fixture: no live data admission is exercised here. */
BOOLEAN KvpSessionLeaseCurrentForData(KVP_SESSION_LEASE_LAB *lease,
                                      const KVP_INSTANCE_ENTRY_LAB *entry)
{ (void)lease; (void)entry; return 0; }
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB entry;
static KVP_RX_RETIREMENT_LAB owner;
static atomic_int halt_done;
static void *halt_worker(void *unused)
{ (void)unused; assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS); atomic_store(&halt_done,1); return NULL; }
static void setup(int *adapter,int *file)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1};
    assert(KvpInstanceRegistryInitialize(&registry,10)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,adapter,id,mac)==NDIS_STATUS_SUCCESS);
    entry.candidate_paused=0; /* fake Restart */
    assert(KvpInstanceClaim(&registry,42,entry.generation,file)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementInitialize(&owner,&registry,42,entry.generation,file)==NDIS_STATUS_SUCCESS);
}
int main(void)
{
    KVP_RX_RETIREMENT_WORKER_TICKET workers[KVP_RX_DETACHED_CAPACITY],replacement,extra,stale;
    KVP_RX_RETIREMENT_TICKET frame_ticket,output_ticket;
    KVP_RX_RETIREMENT_LAB next_owner; UCHAR frame[60],out[60]; ULONG length; int adapter,file,next_file,i;
    int fake_adapter_active=0; pthread_t halt;
    memset(frame,0x42,sizeof(frame)); setup(&adapter,&file);
    for(i=0;i<(int)KVP_RX_DETACHED_CAPACITY;++i)
        assert(KvpRxRetirementWorkerAcquire(&owner,&workers[i])==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementWorkerAcquire(&owner,&extra)==NDIS_STATUS_RESOURCES);
    stale=workers[0]; assert(KvpRxRetirementWorkerRelease(&owner,&workers[0])==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementWorkerAcquire(&owner,&replacement)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementWorkerRelease(&owner,&stale)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxRetirementStage(&owner,frame,sizeof(frame),&frame_ticket)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementCommit(&owner,&frame_ticket,&replacement)==NDIS_STATUS_SUCCESS);
    KvpRxRetirementSeal(&owner);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_SEALED);
    assert(KvpRxRetirementWorkerAcquire(&owner,&extra)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpInstanceClaim(&registry,42,entry.generation,&next_file)==NDIS_STATUS_NOT_ACCEPTED);
    for(i=1;i<(int)KVP_RX_DETACHED_CAPACITY;++i)
        assert(KvpRxRetirementWorkerRelease(&owner,&workers[i])==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_SEALED);
    assert(KvpRxRetirementWorkerRelease(&owner,&replacement)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementWorkerRelease(&owner,&replacement)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_DONE);
    assert(KvpInstanceClaim(&registry,42,entry.generation,&next_file)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementInitialize(&next_owner,&registry,42,entry.generation,&next_file)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementWorkerAcquire(&next_owner,&extra)==NDIS_STATUS_SUCCESS);
    length=99; assert(KvpRxRetirementTake(&next_owner,out,sizeof(out),&length,&extra,&output_ticket)==NDIS_STATUS_NOT_ACCEPTED && length==0);
    assert(KvpRxRetirementWorkerRelease(&next_owner,&extra)==NDIS_STATUS_SUCCESS);
    KvpRxRetirementSeal(&next_owner); assert(KvpRxRetirementPhase(&next_owner)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&next_owner); KvpRxRetirementDestroy(&owner);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    /* The pthread rundown implementation is a test double; dispose its
     * primitives before this fixture reinitializes the same storage. */
    assert(pthread_cond_destroy(&entry.users.zero)==0);
    assert(pthread_mutex_destroy(&entry.users.lock)==0);

    /* A queued but not-started worker owns a model ticket and a long PnP pin.
     * This separate fake adapter counter illustrates a missing integration:
     * Pause could report SUCCESS while Halt waits for the queued worker. */
    setup(&adapter,&file);
    assert(KvpRxRetirementWorkerAcquire(&owner,&extra)==NDIS_STATUS_SUCCESS);
    assert(fake_adapter_active==0); /* simulated Pause would return SUCCESS */
    assert(KvpRxRetirementStage(&owner,frame,sizeof(frame),&frame_ticket)==NDIS_STATUS_SUCCESS);
    assert(pthread_create(&halt,NULL,halt_worker,NULL)==0);
    for(;;) { int published; NdisAcquireSpinLock(&registry.lock); published=entry.published; NdisReleaseSpinLock(&registry.lock); if(!published) break; sched_yield(); }
    assert(!atomic_load(&halt_done));
    assert(KvpRxRetirementWorkerAcquire(&owner,&replacement)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxRetirementCommit(&owner,&frame_ticket,&extra)==NDIS_STATUS_NOT_ACCEPTED);
    length=99; assert(KvpRxRetirementTake(&owner,out,sizeof(out),&length,&extra,&output_ticket)==NDIS_STATUS_NOT_ACCEPTED && length==0);
    KvpRxRetirementSeal(&owner);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_SEALED);
    /* Model a failed enqueue/cancellation returning its worker ticket. */
    assert(KvpRxRetirementWorkerRelease(&owner,&extra)==NDIS_STATUS_SUCCESS);
    assert(pthread_join(halt,NULL)==0 && atomic_load(&halt_done));
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&owner); KvpInstanceRegistryDestroy(&registry);
    /* Stage has no PnP pin: withdrawal completes while its ACK is pending. */
    assert(pthread_cond_destroy(&entry.users.zero)==0);
    assert(pthread_mutex_destroy(&entry.users.lock)==0);
    setup(&adapter,&file);
    assert(KvpRxRetirementStage(&owner,frame,sizeof(frame),&frame_ticket)==NDIS_STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementWorkerAcquire(&owner,&extra)==NDIS_STATUS_NOT_ACCEPTED);
    KvpRxRetirementSeal(&owner);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_SEALED);
    assert(KvpRxRetirementDiscard(&owner,&frame_ticket)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&owner); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: saturation/rollback, retrait PnP simule et attente Halt hypothetique verifies"); return 0;
}
