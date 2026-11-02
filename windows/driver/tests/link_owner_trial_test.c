#include "ndis_link_owner_trial_lab.h"
#include <assert.h>
#include <stdatomic.h>
#include <stdio.h>
static NDIS_TIMER_FUNCTION *callback;
static PVOID callback_context;
static atomic_uint_fast64_t ticks;
static KVP_LINK_OWNER_TRIAL_LAB owner;
static int timer_token, miniport, states[8], count, stop_during_indication, cancelled;
static pthread_mutex_t sync_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t sync_cond=PTHREAD_COND_INITIALIZER;
static int block_indication, entered, release_indication, callback_running, cancel_entered;
static atomic_int pause_completed;
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return atomic_load(&ticks); }
NDIS_STATUS NdisAllocateTimerObject(NDIS_HANDLE h, NDIS_TIMER_CHARACTERISTICS *c, NDIS_HANDLE *t)
{ assert(h==&miniport); callback=c->TimerFunction; callback_context=c->FunctionContext; *t=&timer_token; return 0; }
BOOLEAN NdisSetTimerObject(NDIS_HANDLE t, LARGE_INTEGER due, long period, PVOID p)
{ assert(t==&timer_token && due.QuadPart<0 && period==10 && !p); return 0; }
BOOLEAN NdisCancelTimerObject(NDIS_HANDLE t)
{
    assert(t==&timer_token); pthread_mutex_lock(&sync_lock); cancel_entered=1;
    pthread_cond_broadcast(&sync_cond);
    while(callback_running) pthread_cond_wait(&sync_cond,&sync_lock);
    cancelled=1; pthread_mutex_unlock(&sync_lock); return 1;
}
void NdisFreeTimerObject(NDIS_HANDLE t) { assert(t==&timer_token && cancelled); }
NDIS_STATUS KvpNdisIndicateLinkStateLab(NDIS_HANDLE h, BOOLEAN connected)
{
    assert(h==&miniport && count<8); states[count++]=connected;
    if(stop_during_indication && connected) KvpLinkOwnerTrialStop(&owner);
    if(block_indication && connected) {
        pthread_mutex_lock(&sync_lock); entered=1; pthread_cond_broadcast(&sync_cond);
        while(!release_indication) pthread_cond_wait(&sync_cond,&sync_lock);
        pthread_mutex_unlock(&sync_lock);
    }
    return 0;
}
static void tick(void) { callback(0,callback_context,0,0); }
static void *run_tick(void *p)
{
    (void)p; pthread_mutex_lock(&sync_lock); callback_running=1; pthread_mutex_unlock(&sync_lock);
    tick(); pthread_mutex_lock(&sync_lock); callback_running=0;
    pthread_cond_broadcast(&sync_cond); pthread_mutex_unlock(&sync_lock); return 0;
}
static void *destroy_owner(void *p) { (void)p; KvpLinkOwnerTrialDestroy(&owner); return 0; }
static void *renew_expired(void *p)
{ (void)p; assert(!KvpLinkOwnerTrialRenew(&owner,1,200,300)); return 0; }
static void pause_drained(PVOID p)
{
    assert(p==&owner && !owner.indicating && !owner.indicated);
    assert(atomic_fetch_add(&pause_completed,1)==0);
}
/* Inject the not-yet-supported future state only in this test. */
static ULONG64 simulate_admit(ULONG64 deadline)
{
    ULONG64 epoch;
    NdisAcquireSpinLock(&owner.lock);
    assert(!owner.stopped && !owner.active && !owner.indicated && !owner.indicating);
    epoch=++owner.epoch; owner.deadline=deadline;
    owner.last_time=atomic_load(&ticks); owner.active=1;
    NdisReleaseSpinLock(&owner.lock);
    return epoch;
}
int main(void)
{
    ULONG64 e, next; pthread_t worker, destroyer;
    atomic_store(&ticks,100);
    assert(KvpLinkOwnerTrialInitialize(&owner,&miniport)==0);
    assert(KvpLinkOwnerTrialResume(&owner));
    assert(!KvpLinkOwnerTrialAdmit(&owner,200));
    e=simulate_admit(200); assert(e==1); tick();
    assert(count==1 && states[0]==1);
    atomic_store(&ticks,150);
    assert(!KvpLinkOwnerTrialRenew(&owner,e,199,300));
    assert(KvpLinkOwnerTrialRenew(&owner,e,200,300));
    atomic_store(&ticks,200); tick(); assert(count==1);
    atomic_store(&ticks,300); tick(); assert(count==2 && states[1]==0);
    assert(!KvpLinkOwnerTrialRenew(&owner,e,300,400));
    next=simulate_admit(400); assert(next==2);
    assert(!KvpLinkOwnerTrialRenew(&owner,e,300,500));
    stop_during_indication=1; tick();
    assert(count==4 && states[2]==1 && states[3]==0);
    assert(!KvpLinkOwnerTrialAdmit(&owner,500));
    KvpLinkOwnerTrialDestroy(&owner); assert(cancelled);
    cancelled=cancel_entered=stop_during_indication=count=0; block_indication=1;
    assert(KvpLinkOwnerTrialInitialize(&owner,&miniport)==0);
    assert(KvpLinkOwnerTrialResume(&owner));
    assert(!KvpLinkOwnerTrialAdmit(&owner,500));
    assert(simulate_admit(500)==1);
    assert(pthread_create(&worker,0,run_tick,0)==0);
    pthread_mutex_lock(&sync_lock); while(!entered) pthread_cond_wait(&sync_cond,&sync_lock);
    pthread_mutex_unlock(&sync_lock);
    /* A hypothetical future admission shows the existing Pause gap: Stop
     * returns while Connected is still on this fake NDIS stack. */
    assert(KvpLinkOwnerTrialBeginPause(&owner,pause_drained,&owner)==1);
    assert(!atomic_load(&pause_completed));
    assert(!KvpLinkOwnerTrialRevocationDrained(&owner));
    assert(KvpLinkOwnerTrialBeginPause(&owner,pause_drained,&owner)==-1);
    assert(!KvpLinkOwnerTrialResume(&owner));
    assert(pthread_create(&destroyer,0,destroy_owner,0)==0);
    pthread_mutex_lock(&sync_lock); while(!cancel_entered) pthread_cond_wait(&sync_cond,&sync_lock);
    assert(!cancelled); release_indication=1; pthread_cond_broadcast(&sync_cond);
    pthread_mutex_unlock(&sync_lock);
    assert(pthread_join(worker,0)==0 && pthread_join(destroyer,0)==0);
    assert(cancelled && count==2 && states[0]==1 && states[1]==0);
    assert(atomic_load(&pause_completed)==1);
    cancelled=cancel_entered=count=block_indication=0; atomic_store(&ticks,100);
    assert(KvpLinkOwnerTrialInitialize(&owner,&miniport)==0);
    assert(KvpLinkOwnerTrialResume(&owner));
    assert(!KvpLinkOwnerTrialAdmit(&owner,200));
    assert(simulate_admit(200)==1); tick();
    atomic_store(&ticks,200);
    assert(pthread_create(&worker,0,run_tick,0)==0);
    assert(pthread_create(&destroyer,0,renew_expired,0)==0);
    assert(pthread_join(worker,0)==0 && pthread_join(destroyer,0)==0);
    assert(count==2 && states[0]==1 && states[1]==0);
    KvpLinkOwnerTrialDestroy(&owner);
    cancelled=cancel_entered=count=0;
    assert(KvpLinkOwnerTrialInitialize(&owner,&miniport)==0);
    assert(KvpLinkOwnerTrialResume(&owner));
    KvpLinkOwnerTrialStop(&owner);
    assert(KvpLinkOwnerTrialResume(&owner));
    KvpLinkOwnerTrialRemove(&owner); tick();
    assert(count==1 && states[0]==0 && !KvpLinkOwnerTrialResume(&owner));
    KvpLinkOwnerTrialDestroy(&owner);
    puts("LAB_ONLY: timer simule, renouvellement, expiration et stop pendant indication");
    return 0;
}
