#include "ndis_pause_candidate_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#define WORKERS 12
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB instance;
static KVP_LIFECYCLE lifecycle;
static KVP_PAUSE_CANDIDATE_LAB candidate;
static int miniport, completions;
int KeGetCurrentIrql(void) { return 0; }
VOID NdisMPauseComplete(NDIS_HANDLE h)
{
    assert(h==&miniport); ++completions;
    /* Simulated NDIS completion may reenter Halt. The candidate reference is
     * released immediately before the call; no other entrant holds a ref. */
    assert(KvpLifecycleHalt(&lifecycle)==NDIS_STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
}
static void *release_worker(void *unused)
{
    (void)unused;
    if (KvpLifecycleRelease(&lifecycle)) KvpPauseCandidateMarkDrained(&candidate);
    return NULL;
}
int main(void)
{
    pthread_t threads[WORKERS]; int i, adapter;
    KVP_PAUSE_CANDIDATE_LAB sync;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublish(&registry,&instance,42,&adapter)==NDIS_STATUS_SUCCESS);
    KvpLifecycleInitialize(&lifecycle); assert(KvpLifecycleRestart(&lifecycle)==NDIS_STATUS_SUCCESS);
    assert(KvpPauseCandidateInitialize(&sync,&registry,&lifecycle,42,instance.generation,&miniport)==NDIS_STATUS_SUCCESS);
    assert(KvpPauseCandidateBegin(&sync)==NDIS_STATUS_SUCCESS);
    assert(!KvpPauseCandidateTryComplete(&sync) && !completions);
    KvpPauseCandidateDestroy(&sync);
    assert(KvpLifecycleRestart(&lifecycle)==NDIS_STATUS_SUCCESS);
    for(i=0;i<WORKERS;++i) assert(KvpLifecycleAcquire(&lifecycle));
    assert(KvpPauseCandidateInitialize(&candidate,&registry,&lifecycle,42,instance.generation,&miniport)==NDIS_STATUS_SUCCESS);
    KvpPauseCandidateMarkPendingObserved(&candidate); /* ignored before PENDING */
    assert(KvpPauseCandidateBegin(&candidate)==NDIS_STATUS_PENDING);
    assert(!KvpPauseCandidateTryComplete(&candidate));
    for(i=0;i<WORKERS;++i) assert(pthread_create(&threads[i],NULL,release_worker,NULL)==0);
    for(i=0;i<WORKERS;++i) assert(pthread_join(threads[i],NULL)==0);
    assert(!KvpPauseCandidateTryComplete(&candidate) && !completions);
    KvpPauseCandidateMarkPendingObserved(&candidate); /* synthetic post-return signal */
    assert(KvpPauseCandidateTryComplete(&candidate) && completions==1);
    assert(!KvpPauseCandidateTryComplete(&candidate) && completions==1);
    KvpPauseCandidateDestroy(&candidate); KvpLifecycleDestroy(&lifecycle); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: pause sync/pending, synthetic return signal, one completion and reentrant Halt"); return 0;
}
