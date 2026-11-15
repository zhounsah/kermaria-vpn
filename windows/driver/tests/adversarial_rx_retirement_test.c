/* LAB_ONLY: queue/registry under pthread doubles. The test injects the
 * IRP-complete precondition and does not exercise FILE_OBJECT or NDIS. */
#include "kvp_rx_retirement_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include "kvp_session_lease_lab.h"
/* Ownership-only fixture: no live data admission is exercised here. */
BOOLEAN KvpSessionLeaseCurrentForData(KVP_SESSION_LEASE_LAB *lease,
                                      const KVP_INSTANCE_ENTRY_LAB *entry)
{ (void)lease; (void)entry; return 0; }
#define WORKERS 16
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB entry;
static KVP_RX_RETIREMENT_LAB owner_a,owner_b;
static KVP_RX_RETIREMENT_LAB owner_race[2];
static KVP_RX_RETIREMENT_TICKET active;
static atomic_int start,init_start;
static int race_old_file;
static NDIS_STATUS results[WORKERS];
static NDIS_STATUS init_results[2];
typedef struct {
    KVP_RX_RETIREMENT_LAB *owner;
    KVP_RX_RETIREMENT_TICKET ticket;
    pthread_barrier_t start;
    NDIS_STATUS discard_status;
} CANCEL_RACE;
typedef struct {
    KVP_RX_RETIREMENT_LAB *owner;
    KVP_RX_RETIREMENT_TICKET ticket;
    pthread_barrier_t start;
    NDIS_STATUS release_status;
} EFFECT_RACE;
static void *release_worker(void *p)
{
    size_t index=*(size_t *)p;
    while(!atomic_load(&start)) { }
    results[index]=KvpRxRetirementRelease(&owner_a,&active); return NULL;
}
static void *init_worker(void *p)
{
    size_t index=*(size_t *)p;
    while(!atomic_load(&init_start)) { }
    init_results[index]=KvpRxRetirementInitialize(&owner_race[index],&registry,42,entry.generation,&race_old_file);
    return NULL;
}
static void *discard_worker(void *p)
{ CANCEL_RACE *race=p; pthread_barrier_wait(&race->start); race->discard_status=KvpRxRetirementDiscard(race->owner,&race->ticket); return NULL; }
static void *seal_worker(void *p)
{ CANCEL_RACE *race=p; pthread_barrier_wait(&race->start); KvpRxRetirementSeal(race->owner); return NULL; }
static void *effect_release_worker(void *p)
{ EFFECT_RACE *race=p; pthread_barrier_wait(&race->start); race->release_status=KvpRxRetirementRelease(race->owner,&race->ticket); return NULL; }
static void *effect_seal_worker(void *p)
{ EFFECT_RACE *race=p; pthread_barrier_wait(&race->start); KvpRxRetirementSeal(race->owner); return NULL; }
int main(void)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},frame[60],output[60];
    KVP_RX_RETIREMENT_TICKET discarded,pending,second;
    KVP_RX_RETIREMENT_WORKER_TICKET worker, worker_b;
    ULONG length; int old_file,new_file,adapter,i,winners=0; pthread_t workers[WORKERS]; size_t indexes[WORKERS];
    memset(frame,0x5a,sizeof(frame));
    assert(KvpInstanceRegistryInitialize(&registry,10)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    /* Fake Restart opens the registry's lab admission, no NDIS involved. */
    entry.candidate_paused=0;
    assert(KvpInstanceClaim(&registry,42,entry.generation,&old_file)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementInitialize(&owner_a,&registry,42,entry.generation,&old_file)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementInitialize(&owner_b,&registry,42,entry.generation,&old_file)==NDIS_STATUS_NOT_ACCEPTED);
    KvpInstanceReleaseClaim(&registry,42,entry.generation,&old_file); /* stale release must not free owner A */
    assert(KvpRxRetirementStage(&owner_a,frame,sizeof(frame),&discarded)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementDiscard(&owner_a,&discarded)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementCommit(&owner_a,&discarded,NULL)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxRetirementStage(&owner_a,frame,sizeof(frame),&pending)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementWorkerAcquire(&owner_a,&worker)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementCommit(&owner_a,&pending,&worker)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementTake(&owner_a,output,sizeof(output),&length,&worker,&active)==NDIS_STATUS_SUCCESS && length==60);
    assert(KvpRxRetirementDiscard(&owner_a,&active)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxRetirementStage(&owner_a,frame,sizeof(frame),&pending)==NDIS_STATUS_SUCCESS);
    KvpRxRetirementSeal(&owner_a); /* called on hypothetical active-effect stack */
    assert(KvpRxRetirementPhase(&owner_a)==KVP_RX_RETIRE_SEALED);
    assert(KvpRxRetirementCommit(&owner_a,&pending,&worker)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxRetirementStage(&owner_a,frame,sizeof(frame),&second)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpInstanceClaim(&registry,42,entry.generation,&new_file)==NDIS_STATUS_NOT_ACCEPTED);
    for(i=0;i<WORKERS;++i) { indexes[i]=(size_t)i; assert(pthread_create(&workers[i],NULL,release_worker,&indexes[i])==0); }
    atomic_store(&start,1);
    for(i=0;i<WORKERS;++i) {
        assert(pthread_join(workers[i],NULL)==0);
        if(results[i]==NDIS_STATUS_SUCCESS) ++winners;
        else assert(results[i]==NDIS_STATUS_NOT_ACCEPTED);
    }
    assert(winners==1 && KvpRxRetirementPhase(&owner_a)==KVP_RX_RETIRE_SEALED);
    assert(KvpInstanceClaim(&registry,42,entry.generation,&new_file)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxRetirementWorkerRelease(&owner_a,&worker)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementPhase(&owner_a)==KVP_RX_RETIRE_DONE);
    assert(KvpInstanceClaim(&registry,42,entry.generation,&new_file)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementInitialize(&owner_b,&registry,42,entry.generation,&new_file)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementRelease(&owner_b,&active)==NDIS_STATUS_INVALID_DATA);
    assert(KvpRxRetirementCommit(&owner_b,&pending,NULL)==NDIS_STATUS_INVALID_DATA);
    assert(KvpRxRetirementWorkerAcquire(&owner_b,&worker_b)==NDIS_STATUS_SUCCESS);
    length=99; assert(KvpRxRetirementTake(&owner_b,output,sizeof(output),&length,&worker_b,&second)==NDIS_STATUS_NOT_ACCEPTED && length==0);
    assert(KvpRxRetirementWorkerRelease(&owner_b,&worker_b)==NDIS_STATUS_SUCCESS);
    KvpRxRetirementSeal(&owner_a); /* old terminal owner cannot release B's claim */
    assert(KvpInstanceClaim(&registry,42,entry.generation,&old_file)==NDIS_STATUS_NOT_ACCEPTED);
    KvpRxRetirementSeal(&owner_b); assert(KvpRxRetirementPhase(&owner_b)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&owner_a); KvpRxRetirementDestroy(&owner_b);
    /* Two ownership objects race the same original claim: transfer admits
     * exactly one, so the loser cannot retire the winner's claim. */
    assert(KvpInstanceClaim(&registry,42,entry.generation,&race_old_file)==NDIS_STATUS_SUCCESS);
    indexes[0]=0; indexes[1]=1;
    assert(pthread_create(&workers[0],NULL,init_worker,&indexes[0])==0);
    assert(pthread_create(&workers[1],NULL,init_worker,&indexes[1])==0);
    atomic_store(&init_start,1);
    assert(pthread_join(workers[0],NULL)==0 && pthread_join(workers[1],NULL)==0);
    assert((init_results[0]==NDIS_STATUS_SUCCESS)!=(init_results[1]==NDIS_STATUS_SUCCESS));
    i=init_results[0]==NDIS_STATUS_SUCCESS ? 0 : 1;
    assert(init_results[1-i]==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpInstanceClaim(&registry,42,entry.generation,&old_file)==NDIS_STATUS_NOT_ACCEPTED);
    KvpRxRetirementSeal(&owner_race[i]); assert(KvpRxRetirementPhase(&owner_race[i])==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&owner_race[i]);
    /* Race Seal with the final active effect. Both orders must retire once;
     * claim B is denied while the effect is still known to be active. */
    for(i=0;i<32;++i) {
        KVP_RX_RETIREMENT_LAB old_owner; EFFECT_RACE race; KVP_RX_RETIREMENT_WORKER_TICKET worker_race; pthread_t effect_thread,seal_thread;
        assert(KvpInstanceClaim(&registry,42,entry.generation,&race_old_file)==NDIS_STATUS_SUCCESS);
        assert(KvpRxRetirementInitialize(&old_owner,&registry,42,entry.generation,&race_old_file)==NDIS_STATUS_SUCCESS);
        race.owner=&old_owner;
        assert(KvpRxRetirementStage(&old_owner,frame,sizeof(frame),&race.ticket)==NDIS_STATUS_SUCCESS);
        assert(KvpRxRetirementWorkerAcquire(&old_owner,&worker_race)==NDIS_STATUS_SUCCESS);
        assert(KvpRxRetirementCommit(&old_owner,&race.ticket,&worker_race)==NDIS_STATUS_SUCCESS);
        assert(KvpRxRetirementTake(&old_owner,output,sizeof(output),&length,&worker_race,&race.ticket)==NDIS_STATUS_SUCCESS);
        assert(KvpInstanceClaim(&registry,42,entry.generation,&new_file)==NDIS_STATUS_NOT_ACCEPTED);
        assert(KvpRxRetirementWorkerRelease(&old_owner,&worker_race)==NDIS_STATUS_NOT_ACCEPTED);
        assert(pthread_barrier_init(&race.start,NULL,3)==0);
        assert(pthread_create(&effect_thread,NULL,effect_release_worker,&race)==0);
        assert(pthread_create(&seal_thread,NULL,effect_seal_worker,&race)==0);
        pthread_barrier_wait(&race.start);
        assert(pthread_join(effect_thread,NULL)==0 && pthread_join(seal_thread,NULL)==0);
        assert(race.release_status==NDIS_STATUS_SUCCESS && pthread_barrier_destroy(&race.start)==0);
        assert(KvpRxRetirementPhase(&old_owner)==KVP_RX_RETIRE_SEALED);
        assert(KvpRxRetirementWorkerRelease(&old_owner,&worker_race)==NDIS_STATUS_SUCCESS);
        assert(KvpRxRetirementPhase(&old_owner)==KVP_RX_RETIRE_DONE);
        assert(KvpRxRetirementRelease(&old_owner,&race.ticket)==NDIS_STATUS_NOT_ACCEPTED);
        assert(KvpInstanceClaim(&registry,42,entry.generation,&new_file)==NDIS_STATUS_SUCCESS);
        KvpInstanceReleaseClaim(&registry,42,entry.generation,&new_file);
        KvpRxRetirementDestroy(&old_owner);
    }
    /* Discard vs Seal linearizes to either outcome, but never leaves a
     * staged frame visible to the next owner. */
    for(i=0;i<32;++i) {
        KVP_RX_RETIREMENT_LAB old_owner,next_owner; CANCEL_RACE race; KVP_RX_RETIREMENT_WORKER_TICKET next_worker; pthread_t discard_thread,seal_thread;
        assert(KvpInstanceClaim(&registry,42,entry.generation,&race_old_file)==NDIS_STATUS_SUCCESS);
        assert(KvpRxRetirementInitialize(&old_owner,&registry,42,entry.generation,&race_old_file)==NDIS_STATUS_SUCCESS);
        race.owner=&old_owner;
        assert(KvpRxRetirementStage(&old_owner,frame,sizeof(frame),&race.ticket)==NDIS_STATUS_SUCCESS);
        assert(pthread_barrier_init(&race.start,NULL,3)==0);
        assert(pthread_create(&discard_thread,NULL,discard_worker,&race)==0);
        assert(pthread_create(&seal_thread,NULL,seal_worker,&race)==0);
        pthread_barrier_wait(&race.start);
        assert(pthread_join(discard_thread,NULL)==0 && pthread_join(seal_thread,NULL)==0);
        assert(race.discard_status==NDIS_STATUS_SUCCESS || race.discard_status==NDIS_STATUS_NOT_ACCEPTED);
        assert(pthread_barrier_destroy(&race.start)==0 && KvpRxRetirementPhase(&old_owner)==KVP_RX_RETIRE_DONE);
        assert(KvpInstanceClaim(&registry,42,entry.generation,&new_file)==NDIS_STATUS_SUCCESS);
        assert(KvpRxRetirementInitialize(&next_owner,&registry,42,entry.generation,&new_file)==NDIS_STATUS_SUCCESS);
        assert(KvpRxRetirementWorkerAcquire(&next_owner,&next_worker)==NDIS_STATUS_SUCCESS);
        length=99; assert(KvpRxRetirementTake(&next_owner,output,sizeof(output),&length,&next_worker,&second)==NDIS_STATUS_NOT_ACCEPTED && length==0);
        assert(KvpRxRetirementWorkerRelease(&next_owner,&next_worker)==NDIS_STATUS_SUCCESS);
        KvpRxRetirementSeal(&next_owner); assert(KvpRxRetirementPhase(&next_owner)==KVP_RX_RETIRE_DONE);
        KvpRxRetirementDestroy(&old_owner); KvpRxRetirementDestroy(&next_owner);
    }
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: transfert claim, annulation, 16 releases, retrait et isolation entre owners simules"); return 0;
}
