/* LAB_ONLY: real registry/lease/session/retirement/link owner and extracted
 * driver bridges. Fake NDIS and stable kernel-like test storage; no QUIC,
 * SID authentication, Windows scheduling or driver qualification is claimed. */
#include "ndis_data_candidate_lab.h"
#include "ndis_link_owner_trial_lab.h"
#include "kvp_rx_retirement_lab.h"
#include <assert.h>
#include <stdatomic.h>
#include <stdio.h>

typedef struct {
    NDIS_HANDLE miniport_handle;
    KVP_INSTANCE_ENTRY_LAB instance_entry;
    KVP_ADAPTER_RESOURCES resources;
    NDIS_SPIN_LOCK send_lock;
    BOOLEAN stopping, removed, trial_link_initialized;
    ULONG sends_active;
    int sends_drained;
    BOOLEAN pause_pending;
    UCHAR current_mac[6], instance_id[16];
    KVP_LINK_OWNER_TRIAL_LAB trial_link_owner;
} KVP_ADAPTER_CONTEXT;
static KVP_ADAPTER_CONTEXT adapter;
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_FILE_BINDING_LAB file;
static KVP_SESSION_STATE_LAB session;
static KVP_RX_RETIREMENT_LAB retirement;
static KVP_SESSION_RESERVATION_LAB pin;
static UCHAR nonce[16] = {3}, kvp3[16] = {4};
static ULONG64 deadline, number;
static atomic_uint_fast64_t ticks = 100;
static atomic_int release_success;
static NDIS_TIMER_FUNCTION *timer_callback;
static PVOID timer_context;
static int timer_token, dummy_queue, pause_callbacks, allow_connected_status, connected_status;
static pthread_mutex_t clock_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t clock_cond = PTHREAD_COND_INITIALIZER;
static int clock_entered, clock_continue;
static _Thread_local int hold_renewal_clock;
static _Thread_local int hold_owner_release;
static int owner_release_entered;
static ULONG64 lease_at_owner_release, time_at_owner_release;
void KvpTestLockReleased(NDIS_SPIN_LOCK *lock)
{
    if (hold_owner_release && lock == &adapter.trial_link_owner.lock) {
        hold_owner_release = 0;
        /* On the renewal thread: lease.lock is still held. Publish the
         * actual lease storage seen at the very first owner unlock. */
        pthread_mutex_lock(&clock_mutex);
        lease_at_owner_release = session.lease.session.deadline;
        time_at_owner_release = session.lease.last_time;
        owner_release_entered = 1; pthread_cond_broadcast(&clock_cond);
        while (!clock_continue) pthread_cond_wait(&clock_cond,&clock_mutex);
        pthread_mutex_unlock(&clock_mutex);
    }
}

int KeGetCurrentIrql(void) { return PASSIVE_LEVEL; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc)
{
    if (hold_renewal_clock && --hold_renewal_clock == 0) {
        /* The actual lease renewal now owns lease.lock, after its binding
         * lookup. No sleep: force the formerly unsafe preparation window. */
        pthread_mutex_lock(&clock_mutex);
        clock_entered = 1; pthread_cond_broadcast(&clock_cond);
        while (!clock_continue) pthread_cond_wait(&clock_cond,&clock_mutex);
        pthread_mutex_unlock(&clock_mutex); hold_renewal_clock = 0;
    }
    *qpc = 0; return atomic_load(&ticks);
}
NDIS_STATUS NdisAllocateTimerObject(NDIS_HANDLE h, NDIS_TIMER_CHARACTERISTICS *c, NDIS_HANDLE *out)
{
    assert(h == &adapter); timer_callback = c->TimerFunction; timer_context = c->FunctionContext;
    *out = &timer_token; return NDIS_STATUS_SUCCESS;
}
BOOLEAN NdisSetTimerObject(NDIS_HANDLE h, LARGE_INTEGER due, long period, PVOID context)
{ assert(h == &timer_token && due.QuadPart < 0 && period > 0 && !context); return 0; }
BOOLEAN NdisCancelTimerObject(NDIS_HANDLE h) { assert(h == &timer_token); return 1; }
void NdisFreeTimerObject(NDIS_HANDLE h) { assert(h == &timer_token); }
NDIS_STATUS KvpNdisIndicateLinkStateLab(NDIS_HANDLE h, BOOLEAN connected)
{ assert(h == &adapter && (!connected || allow_connected_status)); connected_status=connected; return NDIS_STATUS_SUCCESS; }
#include "link_owner_tuple_bridge.inc"

static void setup(void)
{
    UCHAR id[16] = {1}, mac[6] = {2,0,0,0,0,1}, org[16] = {2};
    ULONG64 claim = 0;
    NdisAllocateSpinLock(&adapter.send_lock);
    adapter.resources.initialized = 1; adapter.resources.tx = (KVP_NDIS_QUEUE *)&dummy_queue;
    adapter.resources.rx_nbl_pool = &adapter;
    adapter.miniport_handle=&adapter;
    assert(KvpInstanceRegistryInitialize(&registry,1) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&adapter.instance_entry);
    assert(KvpLinkOwnerTrialInitialize(&adapter.trial_link_owner,&adapter) == NDIS_STATUS_SUCCESS);
    adapter.trial_link_initialized = 1;
    KvpLinkOwnerTrialSetLeaseObserver(&adapter.trial_link_owner,KvpDriverTrialLeasePoll,&adapter);
    assert(KvpLinkOwnerTrialResume(&adapter.trial_link_owner));
    timer_callback(NULL,timer_context,NULL,NULL); /* before publication */
    assert(KvpInstancePublishWithIdentity(&registry,&adapter.instance_entry,42,&adapter,id,mac) == NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&adapter.instance_entry) == NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&file,&registry);
    assert(KvpFileBindingBind(&file,42,adapter.instance_entry.generation) == NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&session,&file) == NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementPrepareActive(&retirement) == NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateActivate(&session,id,mac,42,adapter.instance_entry.generation,org,nonce,
        KVP_LEASE_MIN_TICKS,&deadline) == NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingTransferActiveCandidate(&file,&session,&retirement,&claim) == NDIS_STATUS_SUCCESS && claim);
    assert(KvpRxRetirementAdoptTransferred(&retirement,&registry,42,adapter.instance_entry.generation,claim) == NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidatePublish(&session) == NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingBeginControl(&file));
    assert(KvpDataCandidateTxAcquire(&adapter.instance_entry,&pin));
}
static BOOLEAN prepare(ULONG64 epoch, const UCHAR id[16], ULONG64 *out)
{
    ULONG64 checked = 99;
    BOOLEAN result = KvpDataCandidatePrepareReadinessTrial(&session,&adapter.instance_entry,42,
        adapter.instance_entry.generation,epoch,nonce,id,KVP_LINK_ATTESTED_FLAGS_TRIAL,out,&checked);
    assert(result ? checked == deadline : checked == 0);
    return result;
}
static void drop_pins(void)
{ KvpDataCandidateTxRelease(&pin); KvpFileBindingEndControl(&file); }
static void finish(int file_stopped)
{
    (void)KvpSessionStateRevoke(&session);
    assert(KvpSessionStateDrainControlOnly(&session) == NDIS_STATUS_SUCCESS);
    if (!file_stopped) assert(KvpFileBindingStop(&file) == NDIS_STATUS_SUCCESS);
    KvpRxRetirementSeal(&retirement);
    assert(KvpRxRetirementPhase(&retirement) == KVP_RX_RETIRE_DONE);
    KvpSessionStateDestroy(&session); KvpRxRetirementDestroy(&retirement);
    KvpFileBindingDestroy(&file);
    timer_callback(NULL,timer_context,NULL,NULL); /* Forget precedes lock destruction */
    assert(KvpInstanceWithdrawAndDrain(&registry,&adapter.instance_entry) == NDIS_STATUS_SUCCESS);
    timer_callback(NULL,timer_context,NULL,NULL); /* after withdrawal, before cancellation */
    KvpLinkOwnerTrialDestroy(&adapter.trial_link_owner); NdisFreeSpinLock(&adapter.send_lock);
    KvpInstanceRegistryDestroy(&registry);
}
static void pause_drained(PVOID p) { assert(p == &adapter); ++pause_callbacks; }
static BOOLEAN reserve(const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 admission,
    ULONG kind, KVP_LINK_EFFECT_REF_TRIAL_LAB *reference)
{
    BOOLEAN accepted;
    /* Hold the documented outer protections through the lower-level
     * reservation. The future data bridge must also validate their state. */
    NdisAcquireSpinLock(&file.lock); NdisAcquireSpinLock(&registry.lock);
    NdisAcquireSpinLock(&session.lock); NdisAcquireSpinLock(&session.lease.lock);
    NdisAcquireSpinLock(&adapter.send_lock);
    accepted = KvpLinkOwnerTrialReserveEffect(&adapter.trial_link_owner,tuple,admission,kind,reference);
    NdisReleaseSpinLock(&adapter.send_lock); NdisReleaseSpinLock(&session.lease.lock);
    NdisReleaseSpinLock(&session.lock); NdisReleaseSpinLock(&registry.lock); NdisReleaseSpinLock(&file.lock);
    return accepted;
}
static void *release_same_reference(void *p)
{
    NDIS_STATUS s = KvpLinkOwnerTrialReleaseEffect(&adapter.trial_link_owner,p);
    assert(s == NDIS_STATUS_SUCCESS || s == NDIS_STATUS_INVALID_DATA);
    if (s == NDIS_STATUS_SUCCESS) atomic_fetch_add(&release_success,1);
    return NULL;
}

typedef struct { ULONG64 prior, result; NDIS_STATUS status; } RENEW_WORK;
static void *renew_held(void *p)
{
    RENEW_WORK *work = p;
    hold_renewal_clock = 1;
    work->status = KvpSessionStateRenew(&session,nonce,work->prior,KVP_LEASE_MIN_TICKS,&work->result);
    return NULL;
}
static void *revoke_renewing(void *p)
{ (void)p; assert(KvpSessionStateRevoke(&session) == NDIS_STATUS_SUCCESS); return NULL; }
static void test_renewal_barrier(ULONG64 epoch, int revoke)
{
    KVP_LINK_OWNER_TRIAL_LAB *owner = &adapter.trial_link_owner;
    RENEW_WORK work = {deadline,99,NDIS_STATUS_INVALID_DATA};
    pthread_t worker, revoker;
    ULONG64 again = 99, rejected = 99, old_deadline = deadline;
    UCHAR wrong_nonce[16] = {99};
    /* Benign bad nonce/replayed deadline cannot consume a tuple number or
     * poison a control-only lease. No prepared owner exists at this point. */
    atomic_store(&ticks,101);
    assert(KvpSessionStateRenew(&session,wrong_nonce,deadline,KVP_LEASE_MIN_TICKS,&rejected) != NDIS_STATUS_SUCCESS);
    assert(!rejected && session.phase == KVP_SESSION_ACTIVE && !session.lease.sealed);
    assert(!pthread_create(&worker,NULL,renew_held,&work));
    pthread_mutex_lock(&clock_mutex);
    while (!clock_entered) pthread_cond_wait(&clock_cond,&clock_mutex);
    pthread_mutex_unlock(&clock_mutex);
    assert(session.trial_renewing);
    assert(!prepare(epoch,kvp3,&again) && !again && !owner->tuple_bound);
    /* A second renewal must not clear the first operation's barrier. */
    assert(KvpSessionStateRenew(&session,nonce,deadline,KVP_LEASE_MIN_TICKS,&rejected) != NDIS_STATUS_SUCCESS);
    assert(!rejected && session.trial_renewing);
    if (revoke) {
        int revoked = 0;
        assert(!pthread_create(&revoker,NULL,revoke_renewing,NULL));
        while (!revoked) {
            NdisAcquireSpinLock(&session.lock);
            revoked = session.phase == KVP_SESSION_REVOKED;
            NdisReleaseSpinLock(&session.lock);
        }
    }
    pthread_mutex_lock(&clock_mutex); clock_continue = 1;
    pthread_cond_broadcast(&clock_cond); pthread_mutex_unlock(&clock_mutex);
    assert(!pthread_join(worker,NULL));
    assert(!session.trial_renewing);
    if (revoke) {
        assert(!pthread_join(revoker,NULL));
        assert(work.status != NDIS_STATUS_SUCCESS && !work.result && session.lease.sealed);
        assert(!adapter.instance_entry.candidate_session && owner->tuple_closed);
    } else {
        assert(work.status == NDIS_STATUS_SUCCESS && work.result == old_deadline+1);
        deadline = work.result;
        assert(KvpSessionStateRenew(&session,nonce,old_deadline,KVP_LEASE_MIN_TICKS,&rejected) != NDIS_STATUS_SUCCESS);
        assert(!rejected && session.phase == KVP_SESSION_ACTIVE && !session.lease.sealed);
        /* An old nominal timeout is not proof of expiry after control-only
         * renewal. The observer must read the CURRENT deadline under lease. */
        atomic_store(&ticks,old_deadline);
        timer_callback(NULL,timer_context,NULL,NULL);
        assert(session.phase == KVP_SESSION_ACTIVE && !session.lease.sealed &&
            adapter.instance_entry.candidate_session == &session && session.lease.session.deadline == deadline);
        assert(prepare(epoch,kvp3,&number) && number == 1);
        assert(session.trial_preparation_number == number && owner->deadline == deadline && owner->tuple.deadline == deadline);
        /* Once staged, the only positive path updates all three deadlines
         * without changing the preparation identity or activating the link. */
        atomic_store(&ticks,old_deadline);
        assert(KvpSessionStateRenew(&session,nonce,deadline,KVP_LEASE_MIN_TICKS,&rejected) == NDIS_STATUS_SUCCESS);
        deadline = rejected;
        assert(session.lease.session.deadline == deadline && owner->deadline == deadline && owner->tuple.deadline == deadline);
        assert(!session.lease.sealed && session.phase == KVP_SESSION_ACTIVE && !owner->active && !owner->tuple_closed);
        assert(owner->admission_number == number && owner->next_admission_number == number+1);
        assert(prepare(epoch,kvp3,&again) && again == number);
        KvpDataCandidateStopByInstance(&adapter.instance_entry);
        assert(KvpSessionStateRenew(&session,nonce,deadline,KVP_LEASE_MAX_TICKS,&rejected) != NDIS_STATUS_SUCCESS && !rejected);
        KvpLinkOwnerTrialStop(owner); assert(KvpLinkOwnerTrialResume(owner));
        assert(!prepare(epoch,kvp3,&again) && !owner->active && owner->tuple_closed);
        KvpLinkOwnerTrialRemove(owner);
    }
    drop_pins(); finish(0);
    puts(revoke ? "PASS LAB_ONLY: revocation pendant KVR1, aucune reussite ni publication residuelle" :
        "PASS LAB_ONLY: KVR1 exclut preparation/concurrent/rejeu puis prolonge les trois deadlines inertes");
}

static void *renew_prepared_held(void *p)
{
    RENEW_WORK *work = p;
    hold_renewal_clock = 2; /* stop at fresh clock under owner, after Match */
    work->status = KvpSessionStateRenew(&session,nonce,work->prior,KVP_LEASE_MIN_TICKS,&work->result);
    return NULL;
}
static void *renew_release_held(void *p)
{
    RENEW_WORK *work = p;
    hold_owner_release = 1;
    work->status = KvpSessionStateRenew(&session,nonce,work->prior,KVP_LEASE_MIN_TICKS,&work->result);
    return NULL;
}
static pthread_mutex_t start_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t start_cond = PTHREAD_COND_INITIALIZER;
static int started, go;
static void *renew_competing(void *p)
{
    RENEW_WORK *work = p;
    pthread_mutex_lock(&start_mutex); ++started; pthread_cond_broadcast(&start_cond);
    while (!go) pthread_cond_wait(&start_cond,&start_mutex);
    pthread_mutex_unlock(&start_mutex);
    work->status = KvpSessionStateRenew(&session,nonce,work->prior,KVP_LEASE_MIN_TICKS,&work->result);
    return NULL;
}
static void *revoke_started(void *p)
{
    pthread_mutex_lock(&start_mutex); ++started; pthread_cond_broadcast(&start_cond);
    pthread_mutex_unlock(&start_mutex);
    return revoke_renewing(p);
}
static void test_prepared_commit(ULONG64 epoch, const char *scenario)
{
    KVP_LINK_OWNER_TRIAL_LAB *owner = &adapter.trial_link_owner;
    RENEW_WORK one = {deadline,99,NDIS_STATUS_INVALID_DATA}, two = one;
    pthread_t first, second;
    ULONG64 old = deadline, again = 99, rejected = 99;
    int concurrent = !strcmp(scenario,"commit-concurrent"), revoke = !strcmp(scenario,"commit-revoke");
    int visible = !strcmp(scenario,"commit-visible");
    assert(prepare(epoch,kvp3,&number) && number);
    atomic_store(&ticks,101);
    if (!strcmp(scenario,"commit-mismatch")) {
        NdisAcquireSpinLock(&owner->lock); ++owner->tuple.claim_generation; NdisReleaseSpinLock(&owner->lock);
        one.status = KvpSessionStateRenew(&session,nonce,old,KVP_LEASE_MIN_TICKS,&one.result);
    } else if (visible) {
        assert(!pthread_create(&first,NULL,renew_release_held,&one));
        pthread_mutex_lock(&clock_mutex);
        while (!owner_release_entered) pthread_cond_wait(&clock_cond,&clock_mutex);
        pthread_mutex_unlock(&clock_mutex);
        /* This reader can acquire owner.lock while every outer lock is still
         * held by the commit thread. Lease storage MUST already match. */
        assert(pthread_mutex_trylock(&file.lock) != 0 && pthread_mutex_trylock(&registry.lock) != 0 &&
            pthread_mutex_trylock(&session.lock) != 0 && pthread_mutex_trylock(&session.lease.lock) != 0 &&
            pthread_mutex_trylock(&adapter.send_lock) != 0);
        NdisAcquireSpinLock(&owner->lock);
        assert(owner->deadline == old+1 && owner->tuple.deadline == lease_at_owner_release &&
            owner->deadline == lease_at_owner_release && owner->last_time == time_at_owner_release &&
            owner->tuple.observed_time == time_at_owner_release && owner->admission_number == number && !owner->active);
        NdisReleaseSpinLock(&owner->lock);
        pthread_mutex_lock(&clock_mutex); clock_continue = 1; pthread_cond_broadcast(&clock_cond);
        pthread_mutex_unlock(&clock_mutex);
        assert(!pthread_join(first,NULL) && one.status == NDIS_STATUS_SUCCESS);
    } else if (concurrent) {
        assert(!pthread_create(&first,NULL,renew_competing,&one));
        assert(!pthread_create(&second,NULL,renew_competing,&two));
        pthread_mutex_lock(&start_mutex);
        while (started != 2) pthread_cond_wait(&start_cond,&start_mutex);
        go = 1; pthread_cond_broadcast(&start_cond); pthread_mutex_unlock(&start_mutex);
        assert(!pthread_join(first,NULL) && !pthread_join(second,NULL));
        assert((one.status == NDIS_STATUS_SUCCESS) != (two.status == NDIS_STATUS_SUCCESS));
        assert(one.status == NDIS_STATUS_SUCCESS ? !two.result : !one.result);
        deadline = one.status == NDIS_STATUS_SUCCESS ? one.result : two.result;
        assert(deadline == old+1 && session.lease.session.deadline == deadline && owner->deadline == deadline &&
            owner->tuple.deadline == deadline && owner->admission_number == number && !owner->active && !owner->tuple_closed);
        assert(session.lease.last_time == owner->last_time && owner->tuple.observed_time == owner->last_time);
        assert(prepare(epoch,kvp3,&again) && again == number);
        assert(KvpSessionStateRenew(&session,nonce,old,KVP_LEASE_MAX_TICKS,&rejected) != NDIS_STATUS_SUCCESS && !rejected);
        assert(!session.lease.sealed && !owner->tuple_closed);
    } else {
        assert(!pthread_create(&first,NULL,renew_prepared_held,&one));
        pthread_mutex_lock(&clock_mutex);
        while (!clock_entered) pthread_cond_wait(&clock_cond,&clock_mutex);
        pthread_mutex_unlock(&clock_mutex);
        /* All locks are held at the fresh commit clock. Neither storage has
         * yet been prolonged; a lock-protected reader must still be blocked. */
        assert(pthread_mutex_trylock(&session.lease.lock) != 0 && pthread_mutex_trylock(&owner->lock) != 0);
        if (revoke) {
            assert(!pthread_create(&second,NULL,revoke_started,NULL));
            pthread_mutex_lock(&start_mutex);
            while (!started) pthread_cond_wait(&start_cond,&start_mutex);
            pthread_mutex_unlock(&start_mutex);
        } else atomic_store(&ticks,!strcmp(scenario,"commit-expiry") ? old : 100);
        pthread_mutex_lock(&clock_mutex); clock_continue = 1; pthread_cond_broadcast(&clock_cond);
        pthread_mutex_unlock(&clock_mutex);
        assert(!pthread_join(first,NULL));
        if (revoke) {
            assert(!pthread_join(second,NULL));
            /* This ordering permits commit-before-revoke, never revival after
             * revoke. The final exact publication and lease are closed. */
            assert(one.status == NDIS_STATUS_SUCCESS && one.result == old+1);
            assert(owner->deadline == one.result && owner->tuple.deadline == one.result);
        }
    }
    if (!concurrent && !visible) {
        if (!revoke) {
            assert(one.status != NDIS_STATUS_SUCCESS && !one.result);
            assert(owner->deadline == old && owner->tuple.deadline == old);
        }
        assert(session.phase == KVP_SESSION_REVOKED && session.lease.sealed && !session.lease.active);
        assert(!adapter.instance_entry.candidate_session && adapter.instance_entry.trial_revocation_session == &session);
        assert(owner->tuple_closed && !owner->active && owner->admission_number == number);
        atomic_store(&ticks,102);
        assert(KvpSessionStateRenew(&session,nonce,owner->deadline,KVP_LEASE_MAX_TICKS,&rejected) != NDIS_STATUS_SUCCESS && !rejected);
        assert(!prepare(epoch,kvp3,&again) && !again);
    }
    assert(owner->next_admission_number == number+1 && !KvpLinkOwnerTrialAdmit(owner,old));
    drop_pins(); finish(0);
    printf("PASS LAB_ONLY: %s, commit conjoint ou scellement sans extension partielle\n",scenario);
}

int main(int argc, char **argv)
{
    KVP_LINK_OWNER_TRIAL_LAB *owner = &adapter.trial_link_owner;
    KVP_LINK_EFFECT_REF_TRIAL_LAB tx = {0}, rx = {0}, denied = {0}, copied;
    KVP_LINK_TUPLE_TRIAL_LAB tuple, wrong;
    ULONG64 again = 99, epoch;
    assert(argc == 2); setup(); epoch = adapter.instance_entry.candidate_epoch;
    if (!strncmp(argv[1],"commit-",7)) { test_prepared_commit(epoch,argv[1]); return 0; }
    if (!strcmp(argv[1],"renewal-barrier") || !strcmp(argv[1],"renewal-revoke")) {
        test_renewal_barrier(epoch,!strcmp(argv[1],"renewal-revoke")); return 0;
    }
    if (!strcmp(argv[1],"pump-expiry")) {
        ULONG64 extended=0;
        assert(KvpSessionStateRenew(&session,nonce,deadline,2*KVP_LEASE_MIN_TICKS,&extended)==NDIS_STATUS_SUCCESS);
        deadline=extended;
    }
    assert(prepare(epoch,kvp3,&number) && number);
    tuple = owner->tuple;
    assert(tuple.file_token == &file && tuple.session_token == &session && tuple.claimant == &retirement &&
        tuple.claim_generation == file.candidate_claim_generation && tuple.luid == 42 &&
        tuple.instance_generation == adapter.instance_entry.generation && tuple.availability_epoch == epoch &&
        tuple.deadline == deadline && !memcmp(tuple.lease_nonce,nonce,16) && !memcmp(tuple.kvp3_session_id,kvp3,16));
    assert(!owner->active && !owner->tuple_closed);
    assert(!KvpLinkOwnerTrialAdmit(owner,deadline));
    assert(!reserve(&tuple,number,KVP_LINK_EFFECT_TX_TRIAL,&denied));
    assert(!reserve(&tuple,number,KVP_LINK_EFFECT_RX_TRIAL,&denied));

    if (!strcmp(argv[1],"pump-expiry")) {
        ULONG64 committed=0, checked=0;
        allow_connected_status=1;
        assert(KvpDataCandidateCommitReadinessTrial(&session,&adapter.instance_entry,42,
            adapter.instance_entry.generation,epoch,nonce,kvp3,KVP_LINK_ATTESTED_FLAGS_TRIAL,
            10000100,10000100,&committed,&checked));
        assert(committed==number && checked==deadline && owner->active);
        timer_callback(NULL,timer_context,NULL,NULL);
        assert(connected_status && owner->active);
        assert(!KvpLinkOwnerTrialPumpHeartbeat(owner,&file,&session,adapter.instance_entry.generation,
            epoch+1,nonce,1,11000100));
        atomic_store(&ticks,1000100);
        assert(KvpLinkOwnerTrialPumpHeartbeat(owner,&file,&session,adapter.instance_entry.generation,
            epoch,nonce,1,11000100));
        atomic_store(&ticks,10000100);
        timer_callback(NULL,timer_context,NULL,NULL);
        assert(!connected_status && !owner->active && owner->tuple_closed &&
            session.phase==KVP_SESSION_ACTIVE && session.lease.active);
        drop_pins(); finish(0);
        puts("PASS LAB_ONLY: armement TX prolonge, RX perdu ferme Connected avant bail");
        return 0;
    }

    if (!strcmp(argv[1],"owner-commit")) {
        ULONG64 committed=0, committed_deadline=0, extended=0;
        wrong=tuple; wrong.availability_epoch++;
        assert(!KvpLinkOwnerTrialCommitPrepared(owner,&wrong,number,10000100,10000100));
        assert(!KvpLinkOwnerTrialCommitPrepared(owner,&tuple,number+1,10000100,10000100));
        assert(!owner->active);
        assert(KvpDataCandidateCommitReadinessTrial(&session,&adapter.instance_entry,42,
            adapter.instance_entry.generation,epoch,nonce,kvp3,KVP_LINK_ATTESTED_FLAGS_TRIAL,
            10000100,10000100,
            &committed,&committed_deadline));
        assert(committed==number && committed_deadline==deadline);
        assert(KvpLinkOwnerTrialCommitPrepared(owner,&tuple,number,10000100,10000100)==number);
        assert(owner->active && owner->admission_number==number);
        assert(reserve(&tuple,number,KVP_LINK_EFFECT_TX_TRIAL,&tx));
        atomic_store(&ticks,101);
        assert(KvpSessionStateRenew(&session,nonce,deadline,KVP_LEASE_MIN_TICKS,&extended)==NDIS_STATUS_SUCCESS);
        assert(extended>deadline && owner->active && owner->deadline==extended &&
            session.lease.session.deadline==extended);
        assert(!KvpLinkOwnerTrialEffectCurrent(owner,&tuple,number,&tx));
        assert(!reserve(&tuple,number,KVP_LINK_EFFECT_RX_TRIAL,&denied));
        tuple=owner->tuple;
        assert(reserve(&tuple,number,KVP_LINK_EFFECT_RX_TRIAL,&rx));
        KvpLinkOwnerTrialSessionRevoked(owner);
        assert(!KvpLinkOwnerTrialCommitPrepared(owner,&tuple,number,10000100,10000100));
        assert(!reserve(&tuple,number,KVP_LINK_EFFECT_RX_TRIAL,&denied));
        assert(KvpLinkOwnerTrialBeginPause(owner,pause_drained,&adapter)==1);
        assert(!pause_callbacks);
        assert(KvpLinkOwnerTrialReleaseEffect(owner,&tx)==NDIS_STATUS_SUCCESS);
        assert(KvpLinkOwnerTrialReleaseEffect(owner,&rx)==NDIS_STATUS_SUCCESS);
        timer_callback(NULL,timer_context,NULL,NULL);
        assert(pause_callbacks==1);
        drop_pins(); finish(0);
        puts("PASS LAB_ONLY: commit exact, revoke et drainage Pause sans reactivation");
        return 0;
    }

    if (!strcmp(argv[1],"transaction")) {
        UCHAR another_id[16] = {5};
        ULONG replay;
        ULONG64 checked = 99, next_number = owner->next_admission_number;
        for (replay = 0; replay < 128; ++replay)
            assert(prepare(epoch,kvp3,&again) && again == number);
        assert(owner->next_admission_number == next_number && !owner->active);
        assert(!prepare(epoch,another_id,&again) && !again && owner->admission_number == number);
        assert(!prepare(epoch+1,kvp3,&again) && !again);
        assert(!KvpDataCandidatePrepareReadinessTrial(&session,&adapter.instance_entry,42,
            adapter.instance_entry.generation,epoch,nonce,kvp3,3,&again,&checked) && !again && !checked);
        assert(owner->next_admission_number == next_number);
        /* Prepared, not active: expiry must still seal the binding without
         * producing Connected or consuming another preparation number. */
        atomic_store(&ticks,deadline);
        timer_callback(NULL,timer_context,NULL,NULL);
        assert(owner->tuple_closed && !owner->active && !KvpLinkOwnerTrialPrepare(owner,&tuple));
        assert(!prepare(epoch,kvp3,&again) && !again && owner->next_admission_number == next_number);
        drop_pins();
        /* Real CLEANUP primitive seals the prepared tuple and publication. */
        assert(KvpFileBindingStop(&file) == NDIS_STATUS_SUCCESS);
        assert(owner->tuple_closed && !owner->active && !adapter.instance_entry.candidate_session);
        assert(!KvpLinkOwnerTrialPrepare(owner,&tuple));
        assert(!KvpDataCandidatePrepareReadinessTrial(&session,&adapter.instance_entry,42,
            adapter.instance_entry.generation,epoch,nonce,kvp3,KVP_LINK_ATTESTED_FLAGS_TRIAL,
            &again,&checked) && !again && !checked);
        /* Pause/Halt stop and Resume must never clear the tuple's seal. */
        KvpLinkOwnerTrialStop(owner); assert(KvpLinkOwnerTrialResume(owner));
        assert(owner->tuple_closed && !KvpLinkOwnerTrialPrepare(owner,&tuple));
        KvpLinkOwnerTrialRemove(owner); assert(!KvpLinkOwnerTrialResume(owner));
        finish(1);
        puts("PASS LAB_ONLY: tuple inerte, 128 rejeux sans consommation, expiration et fermeture/reprise scellees");
    } else if (!strcmp(argv[1],"idle-expiry") || !strcmp(argv[1],"idle-rollback")) {
        ULONG64 next_number = owner->next_admission_number, rejected = 99;
        atomic_store(&ticks,!strcmp(argv[1],"idle-expiry") ? deadline : 99);
        /* No further IOCTL or traffic: the real timer observer seals all
         * three states, not only the local owner. Registry is acquired with
         * owner.lock demonstrably free (nonrecursive pthread test locks). */
        timer_callback(NULL,timer_context,NULL,NULL);
        assert(session.lease.sealed && !session.lease.active && session.phase == KVP_SESSION_REVOKED);
        assert(!adapter.instance_entry.candidate_session && adapter.instance_entry.trial_revocation_session == &session);
        assert(owner->tuple_closed && !owner->active && owner->admission_number == number);
        atomic_store(&ticks,101);
        timer_callback(NULL,timer_context,NULL,NULL);
        assert(!prepare(epoch,kvp3,&again) && !again);
        assert(KvpSessionStateRenew(&session,nonce,deadline,KVP_LEASE_MAX_TICKS,&rejected) != NDIS_STATUS_SUCCESS && !rejected);
        assert(owner->next_admission_number == next_number && !KvpLinkOwnerTrialAdmit(owner,deadline));
        drop_pins(); finish(0);
        puts("PASS LAB_ONLY: timer a trafic nul scelle bail/publication/tuple, expiration ou recul sans resurrection");
    } else if (!strcmp(argv[1],"effects")) {
        pthread_t first, second;
        /* Test-only future COMMITTED state, solely for reference lifetime.
         * Never reached by KVL1/Admit; no QUIC or Connected is simulated. */
        NdisAcquireSpinLock(&owner->lock);
        owner->active = 1;
        owner->pump_tx_deadline = owner->pump_rx_deadline = 10000100;
        NdisReleaseSpinLock(&owner->lock);
        assert(reserve(&tuple,number,KVP_LINK_EFFECT_TX_TRIAL,&tx));
        assert(reserve(&tuple,number,KVP_LINK_EFFECT_RX_TRIAL,&rx));
        assert(!KvpLinkOwnerTrialRxBegin(owner)); /* no legacy counter bypass */
        wrong = tuple; ++wrong.claim_generation;
        assert(!reserve(&wrong,number,KVP_LINK_EFFECT_RX_TRIAL,&denied));
        assert(!reserve(&tuple,number+1,KVP_LINK_EFFECT_TX_TRIAL,&denied));
        copied = tx;
        assert(KvpLinkOwnerTrialReleaseEffect(owner,&copied) == NDIS_STATUS_INVALID_DATA);
        assert(!pthread_create(&first,NULL,release_same_reference,&tx));
        assert(!pthread_create(&second,NULL,release_same_reference,&tx));
        assert(!pthread_join(first,NULL) && !pthread_join(second,NULL));
        assert(atomic_load(&release_success) == 1 && !owner->tx_effects && owner->rx_effects == 1);
        assert(KvpSessionStateRevoke(&session) == NDIS_STATUS_SUCCESS);
        assert(owner->tuple_closed && !owner->active && !KvpLinkOwnerTrialRevocationDrained(owner));
        assert(!reserve(&tuple,number,KVP_LINK_EFFECT_TX_TRIAL,&denied));
        assert(!prepare(epoch,kvp3,&again) && !again);
        assert(KvpLinkOwnerTrialBeginPause(owner,pause_drained,&adapter) == 1);
        timer_callback(NULL,timer_context,NULL,NULL); assert(!pause_callbacks);
        assert(KvpLinkOwnerTrialReleaseEffect(owner,&rx) == NDIS_STATUS_SUCCESS);
        assert(KvpLinkOwnerTrialReleaseEffect(owner,&rx) == NDIS_STATUS_INVALID_DATA);
        timer_callback(NULL,timer_context,NULL,NULL);
        assert(pause_callbacks == 1 && KvpLinkOwnerTrialRevocationDrained(owner));
        assert(KvpLinkOwnerTrialResume(owner) && !KvpLinkOwnerTrialPrepare(owner,&tuple));
        drop_pins(); finish(0);
        puts("PASS LAB_ONLY: references TX/RX numerotees, copie/double release et revoke pendant RX fermees");
    } else assert(!"unknown scenario");
    return 0;
}
