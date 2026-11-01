/* LAB_ONLY: deterministic pthread scheduling of the candidate registry model.
 * No real Pause, Restart, FILE_OBJECT or NDIS adapter is exercised. */
#include "kvp_session_state_lab.h"
#include "ndis_queue_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB entry;
static KVP_FILE_BINDING_LAB racing_file;
static KVP_SESSION_STATE_LAB racing_state;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond=PTHREAD_COND_INITIALIZER;
static _Thread_local int watched,registry_locks;
static int staged,resume_associate;
static NDIS_STATUS associate_status;
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return 100; }
void KvpAdversarialSessionBeforeLock(NDIS_SPIN_LOCK *candidate)
{
    if(!watched || candidate!=&registry.lock || ++registry_locks!=2) return;
    assert(pthread_mutex_lock(&lock)==0); staged=1; assert(pthread_cond_broadcast(&cond)==0);
    while(!resume_associate) assert(pthread_cond_wait(&cond,&lock)==0);
    assert(pthread_mutex_unlock(&lock)==0);
}
static void *initialize(void *unused)
{ (void)unused; watched=1; registry_locks=0; associate_status=KvpSessionStateInitialize(&racing_state,&racing_file); return NULL; }
static void close_file(KVP_FILE_BINDING_LAB *file)
{ assert(KvpFileBindingClose(file)==NDIS_STATUS_SUCCESS); KvpFileBindingDestroy(file); }
static void no_persistent_pnp_reference(void)
{
    assert(pthread_mutex_lock(&entry.users.lock)==0);
    assert(entry.users.users==0);
    assert(pthread_mutex_unlock(&entry.users.lock)==0);
}
int main(void)
{
    KVP_FILE_BINDING_LAB initial,old,new_file; KVP_SESSION_STATE_LAB old_state,new_state;
    KVP_SESSION_RESERVATION_LAB held,denied; KVP_NDIS_QUEUE *queue;
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},org[16]={2},nonce[16]={3}; ULONG64 deadline; int adapter; pthread_t thread;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&initial,&registry);
    assert(KvpFileBindingBind(&initial,42,entry.generation)==NDIS_STATUS_NOT_ACCEPTED);
    close_file(&initial);
    assert(KvpDataCandidateResumeByInstance(&entry)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&racing_file,&registry);
    assert(KvpFileBindingBind(&racing_file,42,entry.generation)==NDIS_STATUS_SUCCESS);
    assert(pthread_create(&thread,NULL,initialize,NULL)==0);
    assert(pthread_mutex_lock(&lock)==0); while(!staged) assert(pthread_cond_wait(&cond,&lock)==0); assert(pthread_mutex_unlock(&lock)==0);
    /* BIND has succeeded, but an entire Pause/Restart wins before the state
     * association. That pre-Pause claim must remain permanently stale. */
    KvpDataCandidateStopByInstance(&entry);
    assert(KvpDataCandidateResumeByInstance(&entry)==NDIS_STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock)==0); resume_associate=1; assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0);
    assert(pthread_join(thread,NULL)==0 && associate_status==NDIS_STATUS_NOT_ACCEPTED);
    close_file(&racing_file);
    KvpFileBindingInitialize(&old,&registry); assert(KvpFileBindingBind(&old,42,entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&old_state,&old)==NDIS_STATUS_SUCCESS);
    no_persistent_pnp_reference();
    assert(KvpSessionStateActivate(&old_state,id,mac,42,entry.generation,org,nonce,10000000,&deadline)==NDIS_STATUS_SUCCESS);
    KvpDataCandidateStopByInstance(&entry);
    assert(KvpDataCandidateResumeByInstance(&entry)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidatePublish(&old_state)==NDIS_STATUS_NOT_ACCEPTED);
    assert(!KvpDataCandidateTxAcquire(&entry,&denied));
    assert(KvpSessionStateActivate(&old_state,id,mac,42,entry.generation,org,nonce,10000000,&deadline)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionStateDrainControlOnly(&old_state)==NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&old_state); close_file(&old);
    /* Only a fresh binding/session after Restart may be published in the model. */
    KvpFileBindingInitialize(&new_file,&registry); assert(KvpFileBindingBind(&new_file,42,entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&new_state,&new_file)==NDIS_STATUS_SUCCESS);
    nonce[0]=4;
    assert(KvpSessionStateActivate(&new_state,id,mac,42,entry.generation,org,nonce,10000000,&deadline)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidatePublish(&new_state)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateTxAcquire(&entry,&held)); KvpDataCandidateTxRelease(&held);
    no_persistent_pnp_reference();
    KvpDataCandidateStopByInstance(&entry); assert(!KvpDataCandidateTxAcquire(&entry,&denied));
    queue=KvpNdisQueueCreate(); assert(queue);
    assert(KvpSessionStateDrainAndPurge(&new_state,queue)==NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&new_state); close_file(&new_file);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&entry)==NDIS_STATUS_NOT_ACCEPTED);
    KvpNdisQueueDestroy(queue); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: BIND/association/Pause/Restart et session neuve simules"); return 0;
}
