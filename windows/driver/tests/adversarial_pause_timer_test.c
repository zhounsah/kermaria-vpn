/* LAB_ONLY. Reuse the candidate's existing fake NDIS harness. No timer, DPC,
 * Windows kernel, driver installation or real Pause callback is executed. */
#define main KvpEarlierPauseOrderTestMain
#include "adversarial_pause_order_test.c"
#undef main
static atomic_int simulated_timer_expired;
static void *simulated_timer_dpc(void *unused)
{
    (void)unused;
    /* A timer expiring independently of the Pause return does not prove that
     * Begin has returned. This violates the candidate model's precondition;
     * the test does not establish whether that ordering is invalid in NDIS. */
    atomic_store(&simulated_timer_expired,1);
    KvpPauseCandidateMarkPendingObserved(&candidate);
    assert(KvpPauseCandidateTryComplete(&candidate)==1);
    return NULL;
}
int main(void)
{
    pthread_t pause_thread,dpc_thread;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublish(&registry,&entry,42,&adapter)==NDIS_STATUS_SUCCESS);
    KvpLifecycleInitialize(&lifecycle);
    assert(KvpLifecycleRestart(&lifecycle)==NDIS_STATUS_SUCCESS);
    assert(KvpLifecycleAcquire(&lifecycle));
    assert(KvpPauseCandidateInitialize(&candidate,&registry,&lifecycle,42,entry.generation,&miniport)==NDIS_STATUS_SUCCESS);
    assert(pthread_create(&pause_thread,NULL,begin,NULL)==0);
    assert(pthread_mutex_lock(&lock)==0);
    while(!staged) assert(pthread_cond_wait(&cond,&lock)==0);
    assert(pthread_mutex_unlock(&lock)==0);
    assert(!atomic_load(&returned));
    assert(KvpLifecycleRelease(&lifecycle)==1); KvpPauseCandidateMarkDrained(&candidate);
    assert(!KvpPauseCandidateTryComplete(&candidate));
    /* Scheduled expiry replaces any real wait and happens while Begin is
     * still stopped immediately before its return. */
    assert(pthread_create(&dpc_thread,NULL,simulated_timer_dpc,NULL)==0);
    assert(pthread_join(dpc_thread,NULL)==0);
    assert(atomic_load(&simulated_timer_expired) && !atomic_load(&returned));
    assert(completions==1 && completed_before_return==1);
    assert(pthread_mutex_lock(&lock)==0); resume_begin=1;
    assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0);
    assert(pthread_join(pause_thread,NULL)==0 && atomic_load(&returned));
    KvpPauseCandidateDestroy(&candidate); KvpLifecycleDestroy(&lifecycle);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: DPC fictif avant retour C ; validite NDIS de cet ordre non testee"); return 0;
}
