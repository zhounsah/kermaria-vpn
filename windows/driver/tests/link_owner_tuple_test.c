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
    KVP_INSTANCE_ENTRY_LAB instance_entry;
    KVP_ADAPTER_RESOURCES resources;
    NDIS_SPIN_LOCK send_lock;
    BOOLEAN stopping, removed, trial_link_initialized;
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
static int timer_token, dummy_queue, pause_callbacks;
static pthread_mutex_t clock_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t clock_cond = PTHREAD_COND_INITIALIZER;
static int clock_entered, clock_continue;
static _Thread_local int hold_renewal_clock;

int KeGetCurrentIrql(void) { return PASSIVE_LEVEL; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc)
{
    if (hold_renewal_clock) {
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
{ assert(h == &adapter && !connected); return NDIS_STATUS_SUCCESS; }
#include "link_owner_tuple_bridge.inc"

static void setup(void)
{
    UCHAR id[16] = {1}, mac[6] = {2,0,0,0,0,1}, org[16] = {2};
    ULONG64 claim = 0;
    NdisAllocateSpinLock(&adapter.send_lock);
    adapter.resources.initialized = 1; adapter.resources.tx = (KVP_NDIS_QUEUE *)&dummy_queue;
    adapter.resources.rx_nbl_pool = &adapter;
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
        /* Once staged, even a well-formed fresh renewal must close instead of
         * succeeding on the lease alone. This is the deliberate closed gate. */
        atomic_store(&ticks,old_deadline);
        assert(KvpSessionStateRenew(&session,nonce,deadline,KVP_LEASE_MIN_TICKS,&rejected) != NDIS_STATUS_SUCCESS);
        assert(!rejected && session.lease.sealed && !session.lease.active && session.phase == KVP_SESSION_REVOKED);
        assert(!adapter.instance_entry.candidate_session && adapter.instance_entry.trial_revocation_session == &session);
        assert(owner->tuple_closed && !owner->active && owner->deadline == deadline && owner->admission_number == number);
        assert(owner->next_admission_number == number+1 && !prepare(epoch,kvp3,&again));
        assert(KvpSessionStateRenew(&session,nonce,deadline,KVP_LEASE_MAX_TICKS,&rejected) != NDIS_STATUS_SUCCESS && !rejected);
        KvpDataCandidateStopByInstance(&adapter.instance_entry);
        KvpLinkOwnerTrialStop(owner); assert(KvpLinkOwnerTrialResume(owner));
        assert(!prepare(epoch,kvp3,&again) && !owner->active && owner->tuple_closed);
        KvpLinkOwnerTrialRemove(owner);
    }
    drop_pins(); finish(0);
    puts(revoke ? "PASS LAB_ONLY: revocation pendant KVR1, aucune reussite ni publication residuelle" :
        "PASS LAB_ONLY: KVR1 exclut preparation/concurrent/rejeu, tuple prepare ferme sans prolongation seule");
}

int main(int argc, char **argv)
{
    KVP_LINK_OWNER_TRIAL_LAB *owner = &adapter.trial_link_owner;
    KVP_LINK_EFFECT_REF_TRIAL_LAB tx = {0}, rx = {0}, denied = {0}, copied;
    KVP_LINK_TUPLE_TRIAL_LAB tuple, wrong;
    ULONG64 again = 99, epoch;
    assert(argc == 2); setup(); epoch = adapter.instance_entry.candidate_epoch;
    if (!strcmp(argv[1],"renewal-barrier") || !strcmp(argv[1],"renewal-revoke")) {
        test_renewal_barrier(epoch,!strcmp(argv[1],"renewal-revoke")); return 0;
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
        NdisAcquireSpinLock(&owner->lock); owner->active = 1; NdisReleaseSpinLock(&owner->lock);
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
