/* LAB_ONLY: real session/lease/queue/link-owner and extracted KvpSend.
 * NDIS calls, time, IRQL and adapter layout are doubles, never Windows proof. */
#include "ndis_data_candidate_lab.h"
#include "ndis_link_owner_trial_lab.h"
#include "ndis_send_lab.h"
#include <assert.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include "trial_effect_closed_stubs.h"

typedef int NDIS_PORT_NUMBER;
typedef struct { int signaled; } KEVENT;
#define TRUE 1
#define IO_NO_INCREMENT 0
#define NDIS_SEND_FLAGS_DISPATCH_LEVEL 1
#define NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL 1
#define RtlCompareMemory(a,b,n) (memcmp((a),(b),(n)) == 0 ? (n) : 0)
typedef struct {
    NDIS_HANDLE miniport_handle;
    KVP_ADAPTER_RESOURCES resources;
    UCHAR current_mac[6], instance_id[16];
    NDIS_SPIN_LOCK send_lock;
    KEVENT sends_drained;
    ULONG sends_active;
    BOOLEAN stopping, removed, pause_pending;
    KVP_INSTANCE_ENTRY_LAB instance_entry;
    KVP_LINK_OWNER_TRIAL_LAB link;
} KVP_ADAPTER_CONTEXT;

static KVP_ADAPTER_CONTEXT adapter;
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_FILE_BINDING_LAB file;
static KVP_SESSION_STATE_LAB session;
static UCHAR org[16] = {2}, nonce[16] = {3};
static ULONG64 deadline;
static atomic_uint_fast64_t ticks = 100;
static int completions, revocations, pauses, timer_token;
static _Thread_local int rollback_reads;
static pthread_mutex_t schedule_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t schedule_cond = PTHREAD_COND_INITIALIZER;
static _Thread_local int hold_match_clock;
static int match_entered, release_match;
static atomic_int stop_started, stop_done;
static _Thread_local int hold_rollback_unlock;
static int rollback_entered, release_rollback;
static atomic_int drain_done;
static atomic_int renew_started, renew_done;
static ULONG64 renewed_deadline;
static atomic_int binding_stop_done;
static int binding_stopped;

void KvpTrialAfterUnlock(NDIS_SPIN_LOCK *lock)
{
    if (!hold_rollback_unlock || rollback_reads || lock != &session.lock) return;
    hold_rollback_unlock = 0;
    pthread_mutex_lock(&schedule_lock);
    rollback_entered = 1; pthread_cond_broadcast(&schedule_cond);
    while (!release_rollback) pthread_cond_wait(&schedule_cond, &schedule_lock);
    pthread_mutex_unlock(&schedule_lock);
}

int KeGetCurrentIrql(void) { return PASSIVE_LEVEL; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc)
{
    *qpc = 0;
    if (rollback_reads && --rollback_reads == 0) return 99;
    if (hold_match_clock) {
        pthread_mutex_lock(&schedule_lock);
        match_entered = 1; pthread_cond_broadcast(&schedule_cond);
        while (!release_match) pthread_cond_wait(&schedule_cond, &schedule_lock);
        pthread_mutex_unlock(&schedule_lock);
        hold_match_clock = 0;
    }
    return atomic_load(&ticks);
}
NDIS_STATUS NdisAllocateTimerObject(NDIS_HANDLE h, NDIS_TIMER_CHARACTERISTICS *c, NDIS_HANDLE *out)
{ assert(h == &adapter && c); *out = &timer_token; return NDIS_STATUS_SUCCESS; }
BOOLEAN NdisSetTimerObject(NDIS_HANDLE h, LARGE_INTEGER d, long p, PVOID c)
{ assert(h == &timer_token && d.QuadPart < 0 && p > 0 && !c); return 0; }
BOOLEAN NdisCancelTimerObject(NDIS_HANDLE h) { assert(h == &timer_token); return 1; }
void NdisFreeTimerObject(NDIS_HANDLE h) { assert(h == &timer_token); }
NDIS_STATUS KvpNdisIndicateLinkStateLab(NDIS_HANDLE h, BOOLEAN up)
{ assert(h == &adapter && !up); return NDIS_STATUS_SUCCESS; }
VOID KvpDriverTrialSessionRevoked(KVP_INSTANCE_ENTRY_LAB *e)
{ assert(e == &adapter.instance_entry); ++revocations; KvpLinkOwnerTrialSessionRevoked(&adapter.link); }
ULONG64 KvpDriverTrialPrepareLinkOwner(KVP_INSTANCE_ENTRY_LAB *e, const KVP_LINK_TUPLE_TRIAL_LAB *tuple)
{ assert(e == &adapter.instance_entry && tuple); return 0; }
ULONG64 KvpDriverTrialCommitPrepared(KVP_INSTANCE_ENTRY_LAB *e,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number, ULONG64 tx_deadline, ULONG64 rx_deadline)
{ assert(e == &adapter.instance_entry && tuple && number); (void)tx_deadline; (void)rx_deadline; return 0; }
static void KeClearEvent(KEVENT *e) { e->signaled = 0; }
BOOLEAN KvpDriverTrialRenewPrepared(KVP_INSTANCE_ENTRY_LAB *entry,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number, ULONG64 ttl, ULONG64 *deadline)
{ assert(entry && tuple && number && ttl && deadline); return FALSE; }
static void KeSetEvent(KEVENT *e, int priority, int wait)
{ (void)priority; (void)wait; e->signaled = 1; }
static void NdisMPauseComplete(NDIS_HANDLE h) { assert(h == &adapter); ++pauses; }
static void NdisMSendNetBufferListsComplete(NDIS_HANDLE h, PNET_BUFFER_LIST lists, ULONG flags)
{ assert(h == &adapter && lists && !flags); ++completions; }
#include "../ndis_adapter_trial_lab.inc"
#include "trial_admission_send_extracted.inc"

static void setup(void)
{
    KVP_INSTANCE_ENTRY_LAB *e = &adapter.instance_entry;
    adapter.miniport_handle = &adapter;
    adapter.instance_id[0] = 1; adapter.current_mac[0] = 2; adapter.current_mac[5] = 1;
    NdisAllocateSpinLock(&adapter.send_lock);
    assert(KvpInstanceRegistryInitialize(&registry, 1) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(e);
    assert(KvpInstancePublishWithIdentity(&registry, e, 42, &adapter,
        adapter.instance_id, adapter.current_mac) == NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(e) == NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&file, &registry);
    assert(KvpFileBindingBind(&file, 42, e->generation) == NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&session, &file) == NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateActivate(&session, adapter.instance_id, adapter.current_mac,
        42, e->generation, org, nonce, KVP_LEASE_MIN_TICKS, &deadline) == NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidatePublish(&session) == NDIS_STATUS_SUCCESS);
    adapter.resources.tx = KvpNdisQueueCreate(); assert(adapter.resources.tx);
    adapter.resources.initialized = 1; adapter.resources.rx_nbl_pool = &adapter;
    KvpOidStateInitialize(&adapter.resources.oid);
    assert(KvpLinkOwnerTrialInitialize(&adapter.link, &adapter) == NDIS_STATUS_SUCCESS);
    assert(KvpLinkOwnerTrialResume(&adapter.link));
    assert(!KvpLinkOwnerTrialAdmit(&adapter.link, deadline));
}
static void teardown(int already_drained)
{
    if (!already_drained) {
        (void)KvpSessionStateRevoke(&session);
        assert(KvpSessionStateDrainControlOnly(&session) == NDIS_STATUS_SUCCESS);
    }
    if (binding_stopped) assert(KvpFileBindingReleaseClaim(&file) == NDIS_STATUS_SUCCESS);
    else assert(KvpFileBindingClose(&file) == NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&session); KvpFileBindingDestroy(&file);
    assert(KvpInstanceWithdrawAndDrain(&registry, &adapter.instance_entry) == NDIS_STATUS_SUCCESS);
    KvpLinkOwnerTrialDestroy(&adapter.link);
    KvpNdisQueueDestroy(adapter.resources.tx); KvpOidStateDestroy(&adapter.resources.oid);
    KvpInstanceRegistryDestroy(&registry); NdisFreeSpinLock(&adapter.send_lock);
}
static void assert_invalidated(void)
{
    KVP_INSTANCE_ENTRY_LAB *e = &adapter.instance_entry;
    assert(session.phase == KVP_SESSION_REVOKED && !session.lease.active);
    assert(!e->candidate_session && e->trial_revocation_session == &session);
    assert(revocations == 1 && !adapter.link.active);
    assert(!KvpLinkOwnerTrialRxBegin(&adapter.link));
}
static void inject_link(void)
{
    /* Only tests invalidation of an otherwise unreachable active owner. No
     * Connected indication is requested or simulated by this fixture. */
    NdisAcquireSpinLock(&adapter.link.lock);
    adapter.link.active = 1; adapter.link.epoch = 1;
    adapter.link.last_time = 100; adapter.link.deadline = deadline;
    NdisReleaseSpinLock(&adapter.link.lock);
}
static void *match_thread(void *p)
{
    ULONG64 checked = 0;
    (void)p; hold_match_clock = 1;
    assert(KvpDataCandidateMatchReadinessTrial(&session, &adapter.instance_entry, 42,
        adapter.instance_entry.generation, adapter.instance_entry.candidate_epoch, nonce, &checked));
    assert(checked == deadline); return NULL;
}
static void *stop_thread(void *p)
{
    (void)p; atomic_store(&stop_started, 1);
    KvpDataCandidateStopByInstance(&adapter.instance_entry);
    atomic_store(&stop_done, 1); return NULL;
}
static void *query_thread(void *p)
{
    ULONG64 epoch = 0, checked = 0;
    (void)p; hold_match_clock = 1;
    assert(KvpDataCandidateQueryReadinessTrial(&session, &adapter.instance_entry,
        nonce, &epoch, &checked));
    assert(epoch == adapter.instance_entry.candidate_epoch && checked == deadline);
    return NULL;
}
static void *renew_thread(void *p)
{
    (void)p; atomic_store(&renew_started, 1);
    assert(KvpSessionStateRenew(&session, nonce, deadline, KVP_LEASE_MAX_TICKS,
        &renewed_deadline) == NDIS_STATUS_SUCCESS);
    atomic_store(&renew_done, 1); return NULL;
}
static void *rollback_thread(void *p)
{
    KVP_SESSION_RESERVATION_LAB r = {0};
    (void)p; rollback_reads = 2; hold_rollback_unlock = 1;
    assert(KvpSessionStateReserve(&session, &r) == NDIS_STATUS_NOT_ACCEPTED);
    return NULL;
}
static void *drain_thread(void *p)
{
    (void)p; assert(KvpSessionStateDrainControlOnly(&session) == NDIS_STATUS_SUCCESS);
    atomic_store(&drain_done, 1); return NULL;
}
static void *binding_stop_thread(void *p)
{
    KVP_INSTANCE_ENTRY_LAB *entry = NULL; int retired = 0;
    (void)p;
    assert(KvpFileBindingStopCandidate(&file, &entry, &retired) == NDIS_STATUS_SUCCESS);
    assert(entry == &adapter.instance_entry && !retired);
    KvpInstanceRelease(entry);
    atomic_store(&binding_stop_done, 1); return NULL;
}
int main(int argc, char **argv)
{
    int already_drained = 0;
    assert(argc == 2); setup();
    if (!strcmp(argv[1], "tx")) {
        UCHAR bytes[60] = {0};
        NET_BUFFER nb = {.length = sizeof(bytes), .data = bytes};
        NET_BUFFER other_nb = {.length = sizeof(bytes), .data = bytes};
        NET_BUFFER_LIST second = {.first = &other_nb}, first = {.first = &nb, .next = &second};
        KVP_ADAPTER_DATA_VIEW_LAB view;
        KVP_INSTANCE_ENTRY_LAB *pin = KvpFileBindingAcquire(&file); assert(pin);
        assert(KvpAdapterCandidateResolve(pin, &view)); /* resource snapshot only */
        KvpFileBindingRelease(&file, pin);
        KvpSend(&adapter, &first, 0, 0);
        assert(first.status == NDIS_STATUS_PAUSED && second.status == NDIS_STATUS_PAUSED);
        assert(completions == 1 && !pauses && adapter.resources.tx->count == 0);
        assert(adapter.resources.oid.statistics.ifOutDiscards == 2 && adapter.sends_active == 0);
        puts("PASS LAB_ONLY: KVA1 + resolver cannot accept a TX NBL without readiness");
    } else if (!strcmp(argv[1], "rollback")) {
        KVP_SESSION_RESERVATION_LAB r = {0}; inject_link();
        rollback_reads = 2; /* Inspect=100, reservation clock=99 */
        assert(KvpSessionStateReserve(&session, &r) == NDIS_STATUS_NOT_ACCEPTED);
        assert_invalidated();
        puts("PASS LAB_ONLY: clock rollback revokes publication, lease and injected owner");
    } else if (!strcmp(argv[1], "stop")) {
        inject_link(); KvpDataCandidateStopByInstance(&adapter.instance_entry);
        assert_invalidated();
        puts("PASS LAB_ONLY: Stop invalidates the exact published owner under registry lock");
    } else if (!strcmp(argv[1], "match-stop")) {
        pthread_t reader, stopper; ULONG64 checked = 0, epoch = adapter.instance_entry.candidate_epoch;
        KVP_SESSION_RESERVATION_LAB reservation = {0};
        /* The snapshot's caller owns a binding operation plus real session
         * and PnP pins throughout the race, as required by its contract. */
        assert(KvpFileBindingBeginControl(&file));
        assert(KvpDataCandidateTxAcquire(&adapter.instance_entry, &reservation));
        inject_link();
        assert(!pthread_create(&reader, NULL, match_thread, NULL));
        pthread_mutex_lock(&schedule_lock);
        while (!match_entered) pthread_cond_wait(&schedule_cond, &schedule_lock);
        pthread_mutex_unlock(&schedule_lock);
        assert(!pthread_create(&stopper, NULL, stop_thread, NULL));
        while (!atomic_load(&stop_started)) sched_yield();
        assert(!atomic_load(&stop_done)); /* match holds registry + session + lease */
        pthread_mutex_lock(&schedule_lock); release_match = 1;
        pthread_cond_broadcast(&schedule_cond); pthread_mutex_unlock(&schedule_lock);
        assert(!pthread_join(reader, NULL) && !pthread_join(stopper, NULL));
        assert_invalidated();
        assert(!KvpDataCandidateMatchReadinessTrial(&session, &adapter.instance_entry,
            42, adapter.instance_entry.generation, epoch, nonce, &checked) && !checked);
        assert(KvpDataCandidateResumeByInstance(&adapter.instance_entry) == NDIS_STATUS_SUCCESS);
        assert(KvpDataCandidatePublish(&session) == NDIS_STATUS_NOT_ACCEPTED);
        assert(!KvpLinkOwnerTrialAdmit(&adapter.link, deadline));
        KvpDataCandidateTxRelease(&reservation);
        KvpFileBindingEndControl(&file);
        puts("PASS LAB_ONLY: match/Stop serialized; stale epoch cannot republish after Restart");
    } else if (!strcmp(argv[1], "expiry-match")) {
        KVP_SESSION_RESERVATION_LAB reservation = {0};
        ULONG64 checked = 77;
        assert(KvpFileBindingBeginControl(&file));
        assert(KvpDataCandidateTxAcquire(&adapter.instance_entry, &reservation));
        inject_link();
        assert(KvpLinkOwnerTrialRxBegin(&adapter.link));
        /* The reservation precedes expiration. The final matching itself,
         * not a later IOCTL or timer, must close the whole publication. */
        atomic_store(&ticks, deadline);
        assert(!KvpDataCandidateMatchReadinessTrial(&session, &adapter.instance_entry,
            42, adapter.instance_entry.generation, adapter.instance_entry.candidate_epoch,
            nonce, &checked) && !checked);
        assert_invalidated();
        assert(!KvpLinkOwnerTrialRevocationDrained(&adapter.link));
        KvpLinkOwnerTrialRxEnd(&adapter.link);
        assert(KvpLinkOwnerTrialRevocationDrained(&adapter.link));
        /* Already sealed observations are idempotent, with zero outputs. */
        checked = 99;
        assert(!KvpDataCandidateMatchReadinessTrial(&session, &adapter.instance_entry,
            42, adapter.instance_entry.generation, adapter.instance_entry.candidate_epoch,
            nonce, &checked) && !checked && revocations == 1);
        KvpDataCandidateTxRelease(&reservation); KvpFileBindingEndControl(&file);
        puts("PASS LAB_ONLY: expiration au matching ferme session et proprietaire avant retour");
    } else if (!strcmp(argv[1], "query-renew")) {
        pthread_t querying, renewing;
        KVP_SESSION_RESERVATION_LAB reservation = {0};
        ULONG64 epoch = 99, checked = 99;
        UCHAR wrong_nonce[16] = {99};
        assert(KvpFileBindingBeginControl(&file));
        assert(KvpDataCandidateTxAcquire(&adapter.instance_entry, &reservation));
        assert(!KvpDataCandidateQueryReadinessTrial(&session, &adapter.instance_entry,
            wrong_nonce, &epoch, &checked) && !epoch && !checked);
        assert(!KvpDataCandidateMatchReadinessTrial(&session, &adapter.instance_entry,
            42, adapter.instance_entry.generation, adapter.instance_entry.candidate_epoch + 1,
            nonce, &checked) && !checked);
        assert(session.phase == KVP_SESSION_ACTIVE && session.lease.active && !revocations);
        assert(!pthread_create(&querying, NULL, query_thread, NULL));
        pthread_mutex_lock(&schedule_lock);
        while (!match_entered) pthread_cond_wait(&schedule_cond, &schedule_lock);
        pthread_mutex_unlock(&schedule_lock);
        assert(!pthread_create(&renewing, NULL, renew_thread, NULL));
        while (!atomic_load(&renew_started)) sched_yield();
        assert(!atomic_load(&renew_done));
        pthread_mutex_lock(&schedule_lock); release_match = 1;
        pthread_cond_broadcast(&schedule_cond); pthread_mutex_unlock(&schedule_lock);
        assert(!pthread_join(querying, NULL) && !pthread_join(renewing, NULL));
        assert(renewed_deadline > deadline);
        assert(KvpDataCandidateQueryReadinessTrial(&session, &adapter.instance_entry,
            nonce, &epoch, &checked) && checked == renewed_deadline);
        assert(epoch == adapter.instance_entry.candidate_epoch && !adapter.link.active);
        assert(!KvpLinkOwnerTrialAdmit(&adapter.link, renewed_deadline));
        KvpDataCandidateTxRelease(&reservation); KvpFileBindingEndControl(&file);
        puts("PASS LAB_ONLY: snapshot et renouvellement serialises; mauvais token sans revocation");
    } else if (!strcmp(argv[1], "cleanup-before-wait")) {
        pthread_t stopping;
        /* Represent an existing dispatch operation independently of the
         * staged RX owner. CLEANUP must close its publication before waiting
         * for this operation, rather than only after it has drained. */
        assert(KvpFileBindingBeginControl(&file)); inject_link();
        assert(KvpLinkOwnerTrialRxBegin(&adapter.link));
        assert(!pthread_create(&stopping, NULL, binding_stop_thread, NULL));
        for (;;) {
            int closing;
            pthread_mutex_lock(&file.operations.lock); closing = file.operations.closing;
            pthread_mutex_unlock(&file.operations.lock);
            if (closing) break;
            sched_yield();
        }
        assert(!atomic_load(&binding_stop_done));
        assert_invalidated();
        assert(!KvpLinkOwnerTrialRevocationDrained(&adapter.link));
        assert(!KvpFileBindingBeginControl(&file));
        KvpFileBindingEndControl(&file);
        assert(!pthread_join(stopping, NULL) && atomic_load(&binding_stop_done));
        assert(!KvpLinkOwnerTrialRevocationDrained(&adapter.link));
        KvpLinkOwnerTrialRxEnd(&adapter.link);
        assert(KvpLinkOwnerTrialRevocationDrained(&adapter.link));
        binding_stopped = 1;
        puts("PASS LAB_ONLY: CLEANUP ferme publication et proprietaire avant attente du fichier");
    } else if (!strcmp(argv[1], "rollback-drain")) {
        pthread_t reserving, draining;
        inject_link();
        assert(!pthread_create(&reserving, NULL, rollback_thread, NULL));
        pthread_mutex_lock(&schedule_lock);
        while (!rollback_entered) pthread_cond_wait(&schedule_cond, &schedule_lock);
        pthread_mutex_unlock(&schedule_lock);
        assert(!pthread_create(&draining, NULL, drain_thread, NULL));
        /* Wait for rundown to close while Reserve still owns its reference. */
        for (;;) {
            int closing;
            pthread_mutex_lock(&session.operations.lock); closing = session.operations.closing;
            pthread_mutex_unlock(&session.operations.lock);
            if (closing) break;
            sched_yield();
        }
        assert(!atomic_load(&drain_done));
        pthread_mutex_lock(&schedule_lock); release_rollback = 1;
        pthread_cond_broadcast(&schedule_cond); pthread_mutex_unlock(&schedule_lock);
        assert(!pthread_join(reserving, NULL) && !pthread_join(draining, NULL));
        assert_invalidated();
        assert(atomic_load(&drain_done));
        puts("PASS LAB_ONLY: rollback invalidation survives concurrent rundown closure");
        already_drained = 1;
    } else assert(!"unknown scenario");
    teardown(already_drained); return 0;
}
