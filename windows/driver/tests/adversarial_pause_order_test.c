/* LAB_ONLY: fake NDIS, scheduling hook and pthread synchronization.
 * Deliberately violates the documented MarkPendingObserved precondition to
 * demonstrate why that signal cannot be produced by the current driver. */
#include "ndis_pause_candidate_lab.h"
#include "kvp_file_binding_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB entry;
static KVP_LIFECYCLE lifecycle;
static KVP_PAUSE_CANDIDATE_LAB candidate;
static KVP_FILE_BINDING_LAB file;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond=PTHREAD_COND_INITIALIZER;
static atomic_int returned;
static int staged, resume_begin, intercept=1, completions, premature, reenter;
static int miniport, adapter;
int KeGetCurrentIrql(void) { return 0; }
void KvpPauseTestBeforeReturn(KVP_PAUSE_CANDIDATE_LAB *c, NDIS_STATUS status)
{
    if (!intercept) return;
    assert(c==&candidate && status==NDIS_STATUS_PENDING);
    assert(pthread_mutex_lock(&lock)==0); staged=1;
    assert(pthread_cond_broadcast(&cond)==0);
    while(!resume_begin) assert(pthread_cond_wait(&cond,&lock)==0);
    assert(pthread_mutex_unlock(&lock)==0);
}
VOID NdisMPauseComplete(NDIS_HANDLE h)
{
    assert(h==&miniport); ++completions;
    if (!atomic_load(&returned)) ++premature;
    if (reenter) {
        assert(KvpLifecycleHalt(&lifecycle)==NDIS_STATUS_SUCCESS);
        assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    }
}
static void *begin(void *unused)
{
    NDIS_STATUS result; (void)unused;
    result=KvpPauseCandidateBegin(&candidate);
    atomic_store(&returned,1); assert(result==NDIS_STATUS_PENDING); return NULL;
}
int main(void)
{
    pthread_t thread; KVP_PAUSE_CANDIDATE_LAB subsequent;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublish(&registry,&entry,42,&adapter)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&file,&registry);
    assert(KvpFileBindingBind(&file,42,entry.generation)==NDIS_STATUS_SUCCESS);
    KvpLifecycleInitialize(&lifecycle); assert(KvpLifecycleRestart(&lifecycle)==NDIS_STATUS_SUCCESS);
    assert(KvpLifecycleAcquire(&lifecycle)); /* simulated outstanding RX */
    assert(KvpPauseCandidateInitialize(&candidate,&registry,&lifecycle,42,entry.generation,&miniport)==NDIS_STATUS_SUCCESS);
    assert(pthread_create(&thread,NULL,begin,NULL)==0);
    assert(pthread_mutex_lock(&lock)==0);
    while(!staged) assert(pthread_cond_wait(&cond,&lock)==0);
    assert(pthread_mutex_unlock(&lock)==0);
    assert(!atomic_load(&returned));
    /* Service CLEANUP closes its file; the candidate still holds an independent
     * reference. No actual Windows FILE_OBJECT or NDIS callback is involved. */
    assert(KvpFileBindingClose(&file)==NDIS_STATUS_SUCCESS);
    assert(KvpLifecycleHalt(&lifecycle)==NDIS_STATUS_FAILURE);
    assert(KvpLifecycleRestart(&lifecycle)==NDIS_STATUS_FAILURE);
    assert(KvpLifecycleRelease(&lifecycle)==1); KvpPauseCandidateMarkDrained(&candidate);
    assert(!KvpPauseCandidateTryComplete(&candidate) && completions==0);
    /* Counterexample: a premature producer of the *synthetic* observed signal
     * lets completion run before Begin returns. This is NOT a permitted use. */
    KvpPauseCandidateMarkPendingObserved(&candidate);
    assert(KvpPauseCandidateTryComplete(&candidate)==1);
    assert(completions==1 && premature==1 && !atomic_load(&returned));
    assert(!KvpPauseCandidateTryComplete(&candidate) && completions==1);
    assert(pthread_mutex_lock(&lock)==0); resume_begin=1;
    assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0);
    assert(pthread_join(thread,NULL)==0 && atomic_load(&returned));
    KvpPauseCandidateDestroy(&candidate); KvpFileBindingDestroy(&file);
    /* A distinct, correctly signalled synthetic pause can reenter Halt after
     * completion; the model has no access to candidate data after the call. */
    intercept=0; reenter=1;
    assert(KvpLifecycleRestart(&lifecycle)==NDIS_STATUS_SUCCESS);
    assert(KvpLifecycleAcquire(&lifecycle));
    assert(KvpPauseCandidateInitialize(&subsequent,&registry,&lifecycle,42,entry.generation,&miniport)==NDIS_STATUS_SUCCESS);
    assert(KvpPauseCandidateBegin(&subsequent)==NDIS_STATUS_PENDING);
    assert(KvpLifecycleRelease(&lifecycle)==1); KvpPauseCandidateMarkDrained(&subsequent);
    assert(!KvpPauseCandidateTryComplete(&subsequent));
    KvpPauseCandidateMarkPendingObserved(&subsequent);
    assert(KvpPauseCandidateTryComplete(&subsequent)==1 && completions==2 && premature==1);
    assert(KvpLifecycleRestart(&lifecycle)==NDIS_STATUS_FAILURE);
    KvpPauseCandidateDestroy(&subsequent); KvpLifecycleDestroy(&lifecycle); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: contre-exemple de signal premature et Halt reentrant simule"); return 0;
}
