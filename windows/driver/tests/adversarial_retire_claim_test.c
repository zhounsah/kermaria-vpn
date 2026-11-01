/* LAB_ONLY: test-only orchestration of existing primitives. This is NOT an
 * implemented CLEANUP worker, FILE_OBJECT, RX callback or NDIS proof. */
#include "kvp_session_state_lab.h"
#include "ndis_queue_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>

static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB instance;
static KVP_FILE_BINDING_LAB old_file;
static KVP_SESSION_STATE_LAB old_session;
static KVP_NDIS_QUEUE *queue;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond=PTHREAD_COND_INITIALIZER;
static int purge_entered, permit_purge, worker_done;

int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return 100; }
/* Only the session translation unit is compiled with this hook. */
VOID KvpRetireTestQueueClear(KVP_NDIS_QUEUE *target)
{
    assert(target==queue);
    assert(pthread_mutex_lock(&lock)==0); purge_entered=1;
    assert(pthread_cond_broadcast(&cond)==0);
    while(!permit_purge) assert(pthread_cond_wait(&cond,&lock)==0);
    assert(pthread_mutex_unlock(&lock)==0);
    KvpNdisQueueClear(target);
}
static void assert_old_claim(void)
{
    NdisAcquireSpinLock(&registry.lock);
    assert(instance.claimant==&old_file);
    NdisReleaseSpinLock(&registry.lock);
}
static void denied_competitor(void)
{
    KVP_FILE_BINDING_LAB candidate;
    KvpFileBindingInitialize(&candidate,&registry);
    assert(KvpFileBindingBind(&candidate,42,instance.generation)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpFileBindingClose(&candidate)==NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&candidate);
}
static void *retire_worker(void *unused)
{
    KVP_INSTANCE_ENTRY_LAB *pin=NULL; int retired=0; (void)unused;
    /* This worker is part of the test only. It retains the claim until the
     * old operation has returned and the old queue is fully purged. */
    assert(KvpFileBindingStopCandidate(&old_file,&pin,&retired)==NDIS_STATUS_SUCCESS);
    assert(pin==&instance && !retired);
    assert(KvpSessionStateDrainAndPurge(&old_session,queue)==NDIS_STATUS_SUCCESS);
    KvpInstanceRelease(pin);
    assert(KvpFileBindingReleaseClaim(&old_file)==NDIS_STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock)==0); worker_done=1;
    assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0); return NULL;
}
int main(void)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},org[16]={2},nonce[16]={3};
    UCHAR old_frame[60]={0x42},out[60]; NET_BUFFER frame={60,old_frame,NULL};
    KVP_FILE_BINDING_LAB new_file; KVP_SESSION_STATE_LAB new_session;
    KVP_SESSION_RESERVATION_LAB rx,denied; ULONG64 deadline; ULONG size; pthread_t worker; int adapter;
    assert(KvpInstanceRegistryInitialize(&registry,10)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry,&instance,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&instance)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&old_file,&registry);
    assert(KvpFileBindingBind(&old_file,42,instance.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&old_session,&old_file)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateActivate(&old_session,id,mac,42,instance.generation,org,nonce,10000000,&deadline)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidatePublish(&old_session)==NDIS_STATUS_SUCCESS);
    queue=KvpNdisQueueCreate(); assert(queue);
    assert(KvpNdisQueuePushNetBuffer(queue,&frame)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateReserve(&old_session,&rx)==NDIS_STATUS_SUCCESS);
    /* Hypothetical callback on the RX stack requests only this non-waiting
     * seal. It is NOT the current IRP_MJ_CLEANUP implementation. */
    KvpDataCandidateStopByInstance(&instance);
    assert(KvpSessionStateReserve(&old_session,&denied)==NDIS_STATUS_NOT_ACCEPTED);
    assert(!KvpDataCandidateTxAcquire(&instance,&denied));
    assert_old_claim();
    assert(pthread_create(&worker,NULL,retire_worker,NULL)==0);
    for(;;) { int stopped; NdisAcquireSpinLock(&old_file.lock); stopped=old_file.closed; NdisReleaseSpinLock(&old_file.lock); if(stopped) break; sched_yield(); }
    assert(pthread_mutex_lock(&lock)==0); assert(!worker_done && !purge_entered); assert(pthread_mutex_unlock(&lock)==0);
    /* Stress claim independence even if an early Resume is synthetically
     * requested while cleanup is still waiting for the old RX operation. */
    assert(KvpDataCandidateResumeByInstance(&instance)==NDIS_STATUS_SUCCESS);
    denied_competitor(); assert_old_claim();
    KvpSessionStateRelease(&rx);
    assert(pthread_mutex_lock(&lock)==0); while(!purge_entered) assert(pthread_cond_wait(&cond,&lock)==0);
    assert(!worker_done); assert(pthread_mutex_unlock(&lock)==0);
    denied_competitor(); assert_old_claim();
    assert(pthread_mutex_lock(&lock)==0); permit_purge=1; assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0);
    assert(pthread_join(worker,NULL)==0 && worker_done);
    KvpSessionStateDestroy(&old_session); KvpFileBindingDestroy(&old_file);
    KvpFileBindingInitialize(&new_file,&registry);
    assert(KvpFileBindingBind(&new_file,42,instance.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&new_session,&new_file)==NDIS_STATUS_SUCCESS);
    nonce[0]=4;
    assert(KvpSessionStateActivate(&new_session,id,mac,42,instance.generation,org,nonce,10000000,&deadline)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidatePublish(&new_session)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateReserve(&new_session,&rx)==NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(queue,out,sizeof(out),&size)==NDIS_STATUS_FAILURE && size==0);
    KvpSessionStateRelease(&rx);
    assert(KvpSessionStateRevoke(&new_session)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateDrainAndPurge(&new_session,queue)==NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&new_session); assert(KvpFileBindingClose(&new_file)==NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&new_file);
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
    KvpNdisQueueDestroy(queue); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: orchestration de test scelle, conserve la claim et purge avant nouvelle session"); return 0;
}
