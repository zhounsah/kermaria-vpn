/*
 * LAB_ONLY: experimental NDIS lifecycle, no active data path.
 * Uninstalled, unsigned and not runtime validated. No production use.
 */
#include "kvp_ndis.h"
#include "ndis_resources_lab.h"
#include "ndis_send_lab.h"
#include "ndis_attributes_lab.h"
#include "ndis_identity_lab.h"
#include "kvp_instance_registry_lab.h"
#include "kvp_control_device_lab.h"
#include "ndis_data_candidate_lab.h"
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
#include "ndis_link_owner_trial_lab.h"
#endif
#if defined(KVP_LAB_LINK_MODEL_WIRED) && KVP_LAB_LINK_MODEL_WIRED
#include "kvp_link_admission_lab.h"
#endif
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
#include "kvp_session_state_lab.h"
#endif
#include <bcrypt.h>

#define KVP_ADAPTER_TAG 'aPvK'

DRIVER_INITIALIZE DriverEntry;
MINIPORT_INITIALIZE KvpInitialize;
MINIPORT_HALT KvpHalt;
MINIPORT_UNLOAD KvpUnload;
MINIPORT_PAUSE KvpPause;
MINIPORT_RESTART KvpRestart;
MINIPORT_OID_REQUEST KvpOidRequest;
MINIPORT_SEND_NET_BUFFER_LISTS KvpSend;
MINIPORT_RETURN_NET_BUFFER_LISTS KvpReturn;
MINIPORT_CANCEL_SEND KvpCancelSend;
MINIPORT_CANCEL_OID_REQUEST KvpCancelOidRequest;
MINIPORT_DEVICE_PNP_EVENT_NOTIFY KvpDevicePnpEvent;
MINIPORT_SHUTDOWN KvpShutdown;

static NDIS_HANDLE g_driver_handle;
static NDIS_SPIN_LOCK g_adapter_lock;
static LIST_ENTRY g_adapters;
/* Serializes a whole read/generate/reserve/write cycle for two initializers. */
static KMUTEX g_identity_mutex;
/* Driver-owned registry: initialized before miniport registration and drained
 * by NDIS Halt callbacks before MiniportUnload. Trial data requires an owner. */
static KVP_INSTANCE_REGISTRY_LAB g_instances;
static KVP_CONTROL_DEVICE_LAB g_control_device;
KVP_INSTANCE_REGISTRY_LAB *KvpDriverInstanceRegistryLab(VOID) { return &g_instances; }

typedef struct _KVP_ADAPTER_CONTEXT {
    NDIS_HANDLE miniport_handle;
    KVP_ADAPTER_RESOURCES resources;
    UCHAR current_mac[6];
    UCHAR instance_id[16];
    LIST_ENTRY adapter_link;
    BOOLEAN mac_reserved;
    BOOLEAN instance_id_reserved;
    NDIS_SPIN_LOCK send_lock;
    KEVENT sends_drained;
    ULONG sends_active; /* candidate: admitted TX/RX plus Pause sentinel */
    BOOLEAN stopping;
    BOOLEAN removed;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    KVP_LINK_OWNER_TRIAL_LAB trial_link_owner;
    BOOLEAN trial_link_initialized;
    KVP_ADAPTER_WORK_REF_LAB trial_pause_ref;
    NDIS_HANDLE trial_pause_workitem;
    NDIS_HANDLE trial_pause_miniport;
#endif
#if defined(KVP_LAB_LINK_MODEL_WIRED) && KVP_LAB_LINK_MODEL_WIRED
    KVP_LINK_ADMISSION_LAB link_admission; /* readiness only: no Connected status */
#endif
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    BOOLEAN pause_pending; /* send_lock; completed after tracked TX/RX/link work */
#endif
    KVP_INSTANCE_ENTRY_LAB instance_entry;
} KVP_ADAPTER_CONTEXT;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE && defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
#include "ndis_adapter_trial_lab.inc"
#endif

#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
VOID KvpDriverTrialLeasePoll(PVOID context)
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    /* g_instances precedes miniport registration; adapter outlives the
     * periodic DPC, including failed Initialize and concurrent withdrawal. */
    KvpDataCandidatePollLeaseTrial(&g_instances,&adapter->instance_entry);
}
ULONG64 KvpDriverTrialPrepareLinkOwner(KVP_INSTANCE_ENTRY_LAB *entry,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple)
{
    KVP_ADAPTER_CONTEXT *adapter;
    ULONG64 number = 0;
    /* Caller holds registry/session protection and an actual instance pin. */
    if (!entry || !tuple || KeGetCurrentIrql() > DISPATCH_LEVEL ||
        !(adapter = (KVP_ADAPTER_CONTEXT *)entry->adapter) ||
        &adapter->instance_entry != entry || !adapter->trial_link_initialized ||
        !adapter->resources.initialized || !adapter->resources.tx || !adapter->resources.rx_nbl_pool ||
        tuple->luid != entry->luid || tuple->instance_generation != entry->generation ||
        tuple->availability_epoch != entry->candidate_epoch || tuple->claimant != entry->claimant ||
        tuple->claim_generation != entry->candidate_claim_generation || !entry->candidate_session ||
        tuple->session_token != entry->candidate_session || entry->candidate_owner != entry->candidate_session ||
        tuple->file_token != ((KVP_SESSION_STATE_LAB *)entry->candidate_session)->lease.file)
        return 0;
    NdisAcquireSpinLock(&adapter->send_lock);
    if (!adapter->stopping && !adapter->removed)
        number = KvpLinkOwnerTrialPrepare(&adapter->trial_link_owner,tuple);
    NdisReleaseSpinLock(&adapter->send_lock);
    return number;
}
BOOLEAN KvpDriverTrialRenewPrepared(KVP_INSTANCE_ENTRY_LAB *entry,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number, ULONG64 ttl, ULONG64 *deadline)
{
    KVP_ADAPTER_CONTEXT *adapter;
    KVP_SESSION_STATE_LAB *state;
    BOOLEAN accepted = FALSE;
    /* Caller owns binding/registry/session/lease locks and the actual pin. */
    if (!entry || !tuple || !deadline || KeGetCurrentIrql() > DISPATCH_LEVEL ||
        !(adapter = (KVP_ADAPTER_CONTEXT *)entry->adapter) || &adapter->instance_entry != entry ||
        !adapter->trial_link_initialized || !adapter->resources.initialized ||
        !adapter->resources.tx || !adapter->resources.rx_nbl_pool ||
        !(state = (KVP_SESSION_STATE_LAB *)entry->candidate_session) || entry->candidate_owner != state ||
        tuple->session_token != state || tuple->file_token != state->lease.file ||
        tuple->luid != entry->luid || tuple->instance_generation != entry->generation ||
        tuple->availability_epoch != entry->candidate_epoch || tuple->claimant != entry->claimant ||
        tuple->claim_generation != entry->candidate_claim_generation) return FALSE;
    NdisAcquireSpinLock(&adapter->send_lock);
    if (!adapter->stopping && !adapter->removed)
        accepted = KvpLinkOwnerTrialRenewPrepared(&adapter->trial_link_owner,tuple,number,ttl,
            &state->lease.session.deadline,&state->lease.last_time,deadline);
    NdisReleaseSpinLock(&adapter->send_lock);
    return accepted;
}
ULONG64 KvpDriverTrialCommitPrepared(KVP_INSTANCE_ENTRY_LAB *entry,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number,
    ULONG64 tx_deadline, ULONG64 rx_deadline)
{
    KVP_ADAPTER_CONTEXT *adapter;
    KVP_SESSION_STATE_LAB *state;
    ULONG64 admitted=0;
    /* Caller owns binding, registry, session, lease and the PnP pin. */
    if (!entry || !tuple || !number || KeGetCurrentIrql()>DISPATCH_LEVEL ||
        !(adapter=(KVP_ADAPTER_CONTEXT *)entry->adapter) || &adapter->instance_entry!=entry ||
        !adapter->trial_link_initialized || !adapter->resources.initialized ||
        !adapter->resources.tx || !adapter->resources.rx_nbl_pool ||
        !(state=(KVP_SESSION_STATE_LAB *)entry->candidate_session) || entry->candidate_owner!=state ||
        tuple->file_token!=state->lease.file || tuple->session_token!=state ||
        tuple->luid!=entry->luid || tuple->instance_generation!=entry->generation ||
        tuple->availability_epoch!=entry->candidate_epoch || tuple->claimant!=entry->claimant ||
        tuple->claim_generation!=entry->candidate_claim_generation) return 0;
    NdisAcquireSpinLock(&adapter->send_lock);
    if (!adapter->stopping && !adapter->removed)
        admitted=KvpLinkOwnerTrialCommitPrepared(&adapter->trial_link_owner,tuple,number,
            tx_deadline,rx_deadline);
    NdisReleaseSpinLock(&adapter->send_lock);
    return admitted;
}
VOID KvpDriverTrialSessionRevoked(KVP_INSTANCE_ENTRY_LAB *entry)
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)entry->adapter;
    /* Registry lock is held by caller across the exact session comparison.
     * Publication and registry storage protect this adapter until return. */
    if (adapter != NULL && &adapter->instance_entry == entry) {
#if defined(KVP_DATA_V2) && KVP_DATA_V2
        KVP_SESSION_STATE_LAB *state = (KVP_SESSION_STATE_LAB *)entry->candidate_session;
        if (state && state == entry->candidate_owner && state->lease.file && adapter->resources.tx)
            KvpNdisQueueClearNotification(adapter->resources.tx, state->lease.file);
#endif
        if (adapter->trial_link_initialized)
            KvpLinkOwnerTrialSessionRevoked(&adapter->trial_link_owner);
    }
}
BOOLEAN KvpDriverTrialPumpHeartbeat(KVP_INSTANCE_ENTRY_LAB *entry,
    KVP_FILE_BINDING_LAB *file, KVP_SESSION_STATE_LAB *state,
    const UCHAR nonce[16], ULONG direction, ULONG64 deadline)
{
    KVP_ADAPTER_CONTEXT *adapter;
    BOOLEAN updated=FALSE;
    if (!entry || !file || !state || !nonce ||
        !(adapter=(KVP_ADAPTER_CONTEXT *)entry->adapter) || &adapter->instance_entry!=entry ||
        !adapter->trial_link_initialized) return FALSE;
    NdisAcquireSpinLock(&adapter->send_lock);
    if (!adapter->stopping && !adapter->removed)
        updated=KvpLinkOwnerTrialPumpHeartbeat(&adapter->trial_link_owner,file,state,
            entry->generation,entry->candidate_epoch,nonce,direction,deadline);
    NdisReleaseSpinLock(&adapter->send_lock);
    return updated;
}
BOOLEAN KvpDriverTrialEffectAcquireLocked(KVP_INSTANCE_ENTRY_LAB *entry,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number, ULONG kind, KVP_TRIAL_EFFECT_LAB *effect, BOOLEAN *terminal)
{
    KVP_ADAPTER_CONTEXT *adapter;
    BOOLEAN accepted=FALSE;
    if(!terminal) return FALSE;
    *terminal=(BOOLEAN)1;
    if (!entry || !tuple || !effect || !(adapter=(KVP_ADAPTER_CONTEXT *)entry->adapter) ||
        &adapter->instance_entry!=entry || !adapter->trial_link_initialized ||
        !adapter->resources.initialized || !adapter->resources.tx || !adapter->resources.rx_nbl_pool ||
        tuple->luid!=entry->luid || tuple->instance_generation!=entry->generation ||
        tuple->claimant!=entry->claimant || tuple->claim_generation!=entry->candidate_claim_generation ||
        tuple->availability_epoch!=entry->candidate_epoch || tuple->session_token!=entry->candidate_session ||
        entry->candidate_owner!=entry->candidate_session) return FALSE;
    NdisAcquireSpinLock(&adapter->send_lock);
    *terminal=(BOOLEAN)(adapter->stopping || adapter->removed);
    if (!adapter->stopping && !adapter->removed &&
        KvpLinkOwnerTrialReserveEffect(&adapter->trial_link_owner,tuple,number,kind,&effect->link)) {
        effect->instance=entry; effect->resources=&adapter->resources; effect->miniport=adapter->miniport_handle;
        effect->tuple=*tuple; effect->number=number; effect->release_owner=effect;
        accepted=(BOOLEAN)1;
    }
    if(!accepted && !*terminal) {
        NdisAcquireSpinLock(&adapter->trial_link_owner.lock);
        *terminal=(BOOLEAN)(adapter->trial_link_owner.tuple_closed || adapter->trial_link_owner.stopped || adapter->trial_link_owner.removed);
        NdisReleaseSpinLock(&adapter->trial_link_owner.lock);
    }
    NdisReleaseSpinLock(&adapter->send_lock);
    return accepted;
}
BOOLEAN KvpDriverTrialEffectCurrentLocked(KVP_INSTANCE_ENTRY_LAB *entry,
    const KVP_LINK_TUPLE_TRIAL_LAB *current_tuple, KVP_TRIAL_EFFECT_LAB *effect, BOOLEAN *terminal)
{
    KVP_ADAPTER_CONTEXT *adapter;
    BOOLEAN current=FALSE;
    if(!terminal) return FALSE;
    *terminal=(BOOLEAN)1;
    if (!entry || !current_tuple || !effect || effect->instance!=entry || !(adapter=(KVP_ADAPTER_CONTEXT *)entry->adapter) ||
        &adapter->instance_entry!=entry || !adapter->trial_link_initialized) return FALSE;
    NdisAcquireSpinLock(&adapter->send_lock);
    *terminal=(BOOLEAN)(adapter->stopping || adapter->removed);
    if (!adapter->stopping && !adapter->removed)
        /* The lease clock floor was freshly observed under lease.lock.
         * Reusing the effect's older floor misses rollback between checks. */
        current=KvpLinkOwnerTrialEffectCurrent(&adapter->trial_link_owner,current_tuple,effect->number,&effect->link);
    if(!current && !*terminal) {
        NdisAcquireSpinLock(&adapter->trial_link_owner.lock);
        *terminal=(BOOLEAN)(adapter->trial_link_owner.tuple_closed || adapter->trial_link_owner.stopped || adapter->trial_link_owner.removed);
        NdisReleaseSpinLock(&adapter->trial_link_owner.lock);
    }
    NdisReleaseSpinLock(&adapter->send_lock);
    return current;
}
NDIS_STATUS KvpDriverTrialEffectRelease(KVP_TRIAL_EFFECT_LAB *effect)
{
    KVP_INSTANCE_ENTRY_LAB *pin;
    KVP_LINK_OWNER_TRIAL_LAB *owner;
    NDIS_STATUS status;
    if (!effect || KeGetCurrentIrql()>DISPATCH_LEVEL ||
        InterlockedExchangePointer(&effect->release_owner,NULL)!=effect) return NDIS_STATUS_INVALID_DATA;
    /* Only the single claim winner may touch adapter storage. A copy or a
     * late duplicate cannot race a last pin release and dereference freed
     * owner memory. Storage itself remains caller-owned through all calls. */
    pin=effect->instance; owner=(KVP_LINK_OWNER_TRIAL_LAB *)effect->link.owner;
    if (!pin || !owner) return NDIS_STATUS_INVALID_DATA; /* quarantine the pin on invariant failure */
    status=KvpLinkOwnerTrialReleaseEffect(owner,&effect->link);
    if (status!=NDIS_STATUS_SUCCESS) return status; /* retain storage/pin, fail closed */
    NdisZeroMemory(&effect->tuple,sizeof(effect->tuple));
    effect->instance=NULL; effect->resources=NULL; effect->miniport=NULL; effect->number=0;
    KvpInstanceRelease(pin); /* last adapter access, no session/file dereference */
    return status;
}
NDIS_STATUS KvpDriverTrialEffectDispose(KVP_TRIAL_EFFECT_LAB *effect)
{
    NDIS_STATUS status=KvpDriverTrialEffectRelease(effect);
    if(status==NDIS_STATUS_SUCCESS) {
        NdisZeroMemory(effect,sizeof(*effect)); ExFreePoolWithTag(effect,KVP_TRIAL_EFFECT_TAG);
    }
    return status;
}
BOOLEAN KvpDriverTrialLinkRevocationDrained(KVP_INSTANCE_ENTRY_LAB *entry)
{
    KVP_ADAPTER_CONTEXT *adapter;
    if (!entry || !(adapter = (KVP_ADAPTER_CONTEXT *)entry->adapter) ||
        &adapter->instance_entry != entry || !adapter->trial_link_initialized)
        return FALSE;
    return KvpLinkOwnerTrialRevocationDrained(&adapter->trial_link_owner);
}
#endif

#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
BOOLEAN KvpAdapterCandidateWorkAcquire(KVP_INSTANCE_ENTRY_LAB *pinned,
                                      KVP_ADAPTER_WORK_REF_LAB *reference)
{
    KVP_ADAPTER_DATA_VIEW_LAB view;
    KVP_INSTANCE_ENTRY_LAB *check;
    KVP_ADAPTER_CONTEXT *adapter;
    BOOLEAN accepted = FALSE;
    if (!pinned || !reference || !pinned->candidate_registry ||
        KeGetCurrentIrql() > DISPATCH_LEVEL || reference->owner_address || reference->adapter ||
        reference->resources || reference->miniport)
        return FALSE;
    NdisZeroMemory(&view, sizeof(view));
    if (!KvpAdapterCandidateResolve(pinned, &view)) return FALSE;
    check = KvpInstanceAcquire(pinned->candidate_registry, pinned->luid, pinned->generation);
    if (check != pinned) {
        if (check) KvpInstanceRelease(check);
        return FALSE;
    }
    adapter = (KVP_ADAPTER_CONTEXT *)pinned->adapter;
    if (adapter != NULL && &adapter->instance_entry == pinned && pinned->has_identity &&
        adapter->resources.initialized && adapter->resources.tx &&
        adapter->resources.rx_nbl_pool &&
        view.resources == &adapter->resources && view.miniport != NULL &&
        view.miniport == adapter->miniport_handle &&
        view.luid == pinned->luid && view.generation == pinned->generation &&
        RtlCompareMemory(view.instance_id, pinned->instance_id, 16) == 16 &&
        RtlCompareMemory(view.mac, pinned->mac, 6) == 6 &&
        RtlCompareMemory(adapter->instance_id, pinned->instance_id, 16) == 16 &&
        RtlCompareMemory(adapter->current_mac, pinned->mac, 6) == 6) {
        NdisAcquireSpinLock(&adapter->send_lock);
        if (!adapter->stopping && !adapter->removed &&
            adapter->sends_active < ~(ULONG)0 - 2) {
            if (adapter->sends_active++ == 0) KeClearEvent(&adapter->sends_drained);
            reference->owner_address = reference;
            reference->adapter = adapter;
            reference->resources = &adapter->resources;
            reference->miniport = adapter->miniport_handle;
            accepted = TRUE;
        }
        NdisReleaseSpinLock(&adapter->send_lock);
    }
    KvpInstanceRelease(check);
    return accepted;
}
NDIS_STATUS KvpAdapterCandidateWorkFinish(KVP_ADAPTER_WORK_REF_LAB *reference,
                                          KVP_ADAPTER_PAUSE_TICKET_LAB *ticket)
{
    KVP_ADAPTER_CONTEXT *adapter;
    KVP_NDIS_QUEUE *queue = NULL;
    NDIS_HANDLE miniport;
    if (!reference || !ticket || reference->owner_address != reference ||
        !reference->adapter || !reference->miniport ||
        ticket->miniport || ticket->owner_address || KeGetCurrentIrql() > DISPATCH_LEVEL)
        return NDIS_STATUS_INVALID_DATA;
    adapter = (KVP_ADAPTER_CONTEXT *)reference->adapter;
    miniport = reference->miniport;
    NdisZeroMemory(reference, sizeof(*reference));
    NdisAcquireSpinLock(&adapter->send_lock);
    if (--adapter->sends_active == 0) {
        KeSetEvent(&adapter->sends_drained, IO_NO_INCREMENT, FALSE);
        if (adapter->pause_pending) {
            adapter->pause_pending = FALSE;
            queue = adapter->resources.tx;
            ticket->owner_address = ticket;
            ticket->miniport = miniport;
        }
    }
    NdisReleaseSpinLock(&adapter->send_lock);
    if (queue != NULL) KvpNdisQueueClear(queue);
    return NDIS_STATUS_SUCCESS;
}
NDIS_STATUS KvpAdapterCandidatePurge(KVP_INSTANCE_ENTRY_LAB *instance)
{
    KVP_ADAPTER_CONTEXT *adapter;
    ULONG i;
    if (!instance || !instance->adapter || !instance->luid || !instance->generation ||
        !instance->has_identity || KeGetCurrentIrql() > DISPATCH_LEVEL)
        return NDIS_STATUS_INVALID_DATA;
    /* A real reference held by the caller is a precondition, not something
     * inferable from EX_RUNDOWN_REF or from values supplied by user mode. */
    adapter = (KVP_ADAPTER_CONTEXT *)instance->adapter;
    if (&adapter->instance_entry != instance || !adapter->resources.initialized ||
        !adapter->resources.tx) return NDIS_STATUS_NOT_ACCEPTED;
    for (i=0; i<16; ++i)
        if (adapter->instance_id[i] != instance->instance_id[i]) return NDIS_STATUS_NOT_ACCEPTED;
    for (i=0; i<6; ++i)
        if (adapter->current_mac[i] != instance->mac[i]) return NDIS_STATUS_NOT_ACCEPTED;
    /* Clear invalidates in-flight staging and never reopens a closed queue. */
    KvpNdisQueueClear(adapter->resources.tx);
    return NDIS_STATUS_SUCCESS;
}

BOOLEAN KvpAdapterCandidateRxAcquire(KVP_SESSION_RESERVATION_LAB *session,
                                    KVP_ADAPTER_RX_REF_LAB *reference)
{
    KVP_ADAPTER_DATA_VIEW_LAB view;
    KVP_INSTANCE_ENTRY_LAB *source, *pin;
    KVP_ADAPTER_CONTEXT *adapter;
    BOOLEAN accepted = FALSE;
    if (!reference || KeGetCurrentIrql() > DISPATCH_LEVEL) return FALSE;
    /* The caller owns one zeroed reference. Never overwrite an outstanding
     * pin: losing it would leave Pause/Halt waiting for an unreachable count. */
    if (reference->instance || reference->adapter || reference->resources || reference->miniport)
        return FALSE;
    if (!session || !session->session || !(source = session->instance) || !source->candidate_registry)
        return FALSE;
    NdisZeroMemory(&view,sizeof(view));
    if (!KvpAdapterCandidateResolve(source,&view)) return FALSE;
    pin = KvpInstanceAcquire(source->candidate_registry,source->luid,source->generation);
    if (!pin) return FALSE;
    adapter = (KVP_ADAPTER_CONTEXT *)pin->adapter;
    if (pin == source && adapter != NULL && &adapter->instance_entry == pin &&
        view.resources == &adapter->resources && view.resources->initialized && view.resources->rx_nbl_pool != NULL &&
        view.miniport != NULL && view.miniport == adapter->miniport_handle &&
        view.luid == pin->luid && view.generation == pin->generation && pin->has_identity &&
        RtlCompareMemory(view.instance_id,pin->instance_id,16) == 16 &&
        RtlCompareMemory(view.mac,pin->mac,6) == 6 &&
        RtlCompareMemory(adapter->instance_id,pin->instance_id,16) == 16 &&
        RtlCompareMemory(adapter->current_mac,pin->mac,6) == 6) {
        NdisAcquireSpinLock(&adapter->send_lock);
        /* Leave space for the Pause sentinel; never wrap the work counter. */
        if (!adapter->stopping && !adapter->removed && adapter->sends_active < ~(ULONG)0 - 2) {
            if (adapter->sends_active++ == 0) KeClearEvent(&adapter->sends_drained);
            reference->instance=pin; reference->adapter=adapter;
            reference->resources=&adapter->resources; reference->miniport=adapter->miniport_handle;
            accepted=TRUE;
        }
        NdisReleaseSpinLock(&adapter->send_lock);
    }
    if (!accepted) KvpInstanceRelease(pin);
    return accepted;
}

NDIS_STATUS KvpAdapterCandidateRxFinish(KVP_ADAPTER_RX_REF_LAB *reference,
                                        KVP_ADAPTER_PAUSE_TICKET_LAB *ticket)
{
    KVP_ADAPTER_CONTEXT *adapter;
    KVP_INSTANCE_ENTRY_LAB *pin;
    KVP_NDIS_QUEUE *queue = NULL;
    NDIS_HANDLE miniport;
    if (!reference || !ticket || KeGetCurrentIrql() > DISPATCH_LEVEL) return NDIS_STATUS_INVALID_DATA;
    if (!reference->instance || !reference->adapter || !reference->miniport) return NDIS_STATUS_INVALID_DATA;
    /* The caller supplies an empty private ticket; never overwrite a pending
     * completion, even when an invalid/doubled Finish is attempted. */
    if (ticket->miniport != NULL || ticket->owner_address != NULL) return NDIS_STATUS_INVALID_DATA;
    adapter = (KVP_ADAPTER_CONTEXT *)reference->adapter;
    pin = reference->instance; miniport = reference->miniport;
    NdisZeroMemory(reference,sizeof(*reference));
    /* Halt drains sends_active before withdrawing the registry entry. The
     * active RX count protects adapter access after this PnP release. */
    KvpInstanceRelease(pin);
    NdisAcquireSpinLock(&adapter->send_lock);
    if (--adapter->sends_active == 0) {
        KeSetEvent(&adapter->sends_drained, IO_NO_INCREMENT, FALSE);
        if (adapter->pause_pending) {
            adapter->pause_pending = FALSE;
            queue = adapter->resources.tx;
            ticket->owner_address = ticket;
            ticket->miniport = miniport;
        }
    }
    NdisReleaseSpinLock(&adapter->send_lock);
    /* If this is the last RX, NDIS remains Pausing until the ticket is
     * completed. Caller must not free adapter storage before that point. */
    if (queue != NULL) KvpNdisQueueClear(queue);
    return NDIS_STATUS_SUCCESS;
}

VOID KvpAdapterCandidatePauseComplete(KVP_ADAPTER_PAUSE_TICKET_LAB *ticket)
{
    NDIS_HANDLE miniport;
    if (!ticket || ticket->owner_address != ticket || KeGetCurrentIrql() > DISPATCH_LEVEL) return;
    miniport = InterlockedExchangePointer((PVOID volatile *)&ticket->miniport,NULL);
    if (!miniport) return;
    NdisMPauseComplete(miniport);
    /* NDIS may have reentered Halt; no adapter/IRP access follows. */
}
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
NDIS_IO_WORKITEM_FUNCTION KvpTrialLinkPauseWorker;
_Use_decl_annotations_
VOID KvpTrialLinkPauseWorker(PVOID context, NDIS_HANDLE workitem)
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    NDIS_HANDLE miniport = adapter->trial_pause_miniport;
    adapter->trial_pause_workitem = NULL;
    adapter->trial_pause_miniport = NULL;
    NdisFreeIoWorkItem(workitem);
    NdisMPauseComplete(miniport);
    /* NDIS may have freed adapter; no access follows. */
}
static VOID KvpTrialLinkPauseDrained(PVOID context)
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    KVP_ADAPTER_PAUSE_TICKET_LAB ticket = {0};
    if (KvpAdapterCandidateWorkFinish(&adapter->trial_pause_ref, &ticket) != NDIS_STATUS_SUCCESS)
        return; /* preserve the outstanding pause on invariant failure */
    if (ticket.miniport != NULL) {
        NDIS_HANDLE workitem = adapter->trial_pause_workitem;
        adapter->trial_pause_miniport = ticket.miniport;
        /* No context access after queue: worker may run immediately. */
        NdisQueueIoWorkItem(workitem, KvpTrialLinkPauseWorker, adapter);
    }
}
#endif
#endif

static NDIS_STATUS KvpReserveMac(KVP_ADAPTER_CONTEXT *adapter)
{
    PLIST_ENTRY entry;
    NDIS_STATUS status = NDIS_STATUS_SUCCESS;
    NdisAcquireSpinLock(&g_adapter_lock);
    for (entry = g_adapters.Flink; entry != &g_adapters; entry = entry->Flink) {
        KVP_ADAPTER_CONTEXT *other = CONTAINING_RECORD(entry, KVP_ADAPTER_CONTEXT, adapter_link);
        if (RtlCompareMemory(other->current_mac, adapter->current_mac, 6) == 6) {
            status = NDIS_STATUS_INVALID_DATA;
            break;
        }
    }
    if (status == NDIS_STATUS_SUCCESS) {
        InsertTailList(&g_adapters, &adapter->adapter_link);
        adapter->mac_reserved = TRUE;
    }
    NdisReleaseSpinLock(&g_adapter_lock);
    return status;
}

static VOID KvpReleaseMac(KVP_ADAPTER_CONTEXT *adapter)
{
    NdisAcquireSpinLock(&g_adapter_lock);
    if (adapter->mac_reserved) {
        RemoveEntryList(&adapter->adapter_link);
        adapter->mac_reserved = FALSE;
    }
    NdisReleaseSpinLock(&g_adapter_lock);
}

static NDIS_STATUS KvpReserveIdentity(PVOID context, const UCHAR mac[6])
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    if (!KvpIsValidLabMac(mac, 6)) return NDIS_STATUS_INVALID_DATA;
    NdisMoveMemory(adapter->current_mac, mac, 6);
    return KvpReserveMac(adapter);
}

static VOID KvpReleaseIdentity(PVOID context, const UCHAR mac[6])
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    UNREFERENCED_PARAMETER(mac);
    KvpReleaseMac(adapter);
    NdisZeroMemory(adapter->current_mac, sizeof(adapter->current_mac));
}
static NDIS_STATUS KvpReserveInstanceId(PVOID context, const UCHAR id[16])
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    PLIST_ENTRY entry;
    NDIS_STATUS status = NDIS_STATUS_SUCCESS;
    NdisAcquireSpinLock(&g_adapter_lock);
    for (entry = g_adapters.Flink; entry != &g_adapters; entry = entry->Flink) {
        KVP_ADAPTER_CONTEXT *other = CONTAINING_RECORD(entry, KVP_ADAPTER_CONTEXT, adapter_link);
        if (other->instance_id_reserved && RtlCompareMemory(other->instance_id, id, 16) == 16) {
            status = NDIS_STATUS_INVALID_DATA;
            break;
        }
    }
    if (status == NDIS_STATUS_SUCCESS) {
        NdisMoveMemory(adapter->instance_id, id, 16);
        adapter->instance_id_reserved = TRUE;
    }
    NdisReleaseSpinLock(&g_adapter_lock);
    return status;
}
static VOID KvpReleaseInstanceId(PVOID context, const UCHAR id[16])
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    UNREFERENCED_PARAMETER(id);
    NdisAcquireSpinLock(&g_adapter_lock);
    adapter->instance_id_reserved = FALSE;
    NdisZeroMemory(adapter->instance_id, sizeof(adapter->instance_id));
    NdisReleaseSpinLock(&g_adapter_lock);
}

/* No RX or IPC is connected. Wait for synchronous send completions only. */
static VOID KvpDrainSends(KVP_ADAPTER_CONTEXT *adapter)
{
    NdisAcquireSpinLock(&adapter->send_lock);
    adapter->stopping = TRUE;
    NdisReleaseSpinLock(&adapter->send_lock);
    KeWaitForSingleObject(&adapter->sends_drained, Executive, KernelMode, FALSE, NULL);
    /* Pair with the final sender before freeing the lock or context. */
    NdisAcquireSpinLock(&adapter->send_lock);
    NdisReleaseSpinLock(&adapter->send_lock);
}

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry_path)
{
    NDIS_MINIPORT_DRIVER_CHARACTERISTICS characteristics;
    ULONG64 generation_seed = 0;
    NdisZeroMemory(&characteristics, sizeof(characteristics));
    characteristics.Header.Type = NDIS_OBJECT_TYPE_MINIPORT_DRIVER_CHARACTERISTICS;
    characteristics.Header.Revision = NDIS_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_1;
    characteristics.Header.Size = NDIS_SIZEOF_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_1;
    characteristics.MajorNdisVersion = 6;
    characteristics.MinorNdisVersion = 0;
    characteristics.MajorDriverVersion = 0;
    characteristics.MinorDriverVersion = 1;
    characteristics.InitializeHandlerEx = KvpInitialize;
    characteristics.HaltHandlerEx = KvpHalt;
    characteristics.UnloadHandler = KvpUnload;
    characteristics.PauseHandler = KvpPause;
    characteristics.RestartHandler = KvpRestart;
    characteristics.OidRequestHandler = KvpOidRequest;
    characteristics.SendNetBufferListsHandler = KvpSend;
    characteristics.ReturnNetBufferListsHandler = KvpReturn;
    characteristics.CancelSendHandler = KvpCancelSend;
    characteristics.CancelOidRequestHandler = KvpCancelOidRequest;
    characteristics.DevicePnPEventNotifyHandler = KvpDevicePnpEvent;
    characteristics.ShutdownHandlerEx = KvpShutdown;
    NdisAllocateSpinLock(&g_adapter_lock);
    InitializeListHead(&g_adapters);
    KeInitializeMutex(&g_identity_mutex, 0);
    if (!NT_SUCCESS(BCryptGenRandom(NULL, (PUCHAR)&generation_seed,
                                     sizeof(generation_seed), BCRYPT_USE_SYSTEM_PREFERRED_RNG)) ||
        KvpInstanceRegistryInitialize(&g_instances, generation_seed) != NDIS_STATUS_SUCCESS) {
        NdisFreeSpinLock(&g_adapter_lock);
        return NDIS_STATUS_FAILURE;
    }
    {
        NDIS_STATUS status = NdisMRegisterMiniportDriver(driver, registry_path, NULL,
                                                         &characteristics, &g_driver_handle);
        if (status == NDIS_STATUS_SUCCESS) {
            status = KvpControlRegisterWithRegistryLab(g_driver_handle, &g_control_device,
                                                       &g_instances);
            if (status != NDIS_STATUS_SUCCESS) NdisMDeregisterMiniportDriver(g_driver_handle);
        }
        if (status != NDIS_STATUS_SUCCESS) {
            KvpInstanceRegistryDestroy(&g_instances);
            NdisFreeSpinLock(&g_adapter_lock);
        }
        return status;
    }
}

_Use_decl_annotations_
NDIS_STATUS KvpInitialize(NDIS_HANDLE handle, NDIS_HANDLE driver_context,
                          PNDIS_MINIPORT_INIT_PARAMETERS parameters)
{
    KVP_ADAPTER_CONTEXT *adapter;
    NDIS_STATUS status;
    UNREFERENCED_PARAMETER(driver_context);
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return NDIS_STATUS_FAILURE;
    if (parameters == NULL || parameters->NetLuid.Value == 0)
        return NDIS_STATUS_INVALID_DATA;
    adapter = (KVP_ADAPTER_CONTEXT *)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                                    sizeof(*adapter), KVP_ADAPTER_TAG);
    if (adapter == NULL) return NDIS_STATUS_RESOURCES;
    NdisZeroMemory(adapter, sizeof(*adapter));
    adapter->miniport_handle = handle;
    KvpInstanceEntryInitialize(&adapter->instance_entry);
    NdisAllocateSpinLock(&adapter->send_lock);
#if defined(KVP_LAB_LINK_MODEL_WIRED) && KVP_LAB_LINK_MODEL_WIRED
    KvpLinkAdmissionInitialize(&adapter->link_admission);
#endif
    KeInitializeEvent(&adapter->sends_drained, NotificationEvent, TRUE);
    adapter->stopping = TRUE; /* Successful initialization starts paused. */
    /* MiniportInitializeEx runs at PASSIVE_LEVEL. Never hold the spin lock
     * while querying the per-device registry or calling the system RNG. */
    /* Identity registry and system RNG calls require PASSIVE_LEVEL. A fast
     * mutex raises to APC_LEVEL; a kernel mutex preserves the caller IRQL. */
    (VOID)KeWaitForSingleObject(&g_identity_mutex, Executive, KernelMode, FALSE, NULL);
    status = KvpAcquirePersistentIdentity(handle, adapter, KvpReserveIdentity,
                                          KvpReleaseIdentity, adapter->current_mac);
    if (status == NDIS_STATUS_SUCCESS)
        status = KvpAcquirePersistentInstanceId(handle, adapter, KvpReserveInstanceId,
                                                KvpReleaseInstanceId, adapter->instance_id);
    (VOID)KeReleaseMutex(&g_identity_mutex, FALSE);
    if (status == NDIS_STATUS_SUCCESS) status = KvpResourcesInitialize(&adapter->resources, handle);
    if (status == NDIS_STATUS_SUCCESS)
        status = KvpOidConfigureIdentity(&adapter->resources.oid, adapter->current_mac, 1500);
    if (status == NDIS_STATUS_SUCCESS)
        status = KvpSetAdapterAttributes(handle, adapter, adapter->current_mac);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    if (status == NDIS_STATUS_SUCCESS) {
        status = KvpLinkOwnerTrialInitialize(&adapter->trial_link_owner, handle);
        if (status == NDIS_STATUS_SUCCESS) {
            adapter->trial_link_initialized = TRUE;
            KvpLinkOwnerTrialSetLeaseObserver(&adapter->trial_link_owner,KvpDriverTrialLeasePoll,adapter);
        }
    }
    if (status == NDIS_STATUS_SUCCESS) {
        adapter->trial_pause_workitem = NdisAllocateIoWorkItem(handle);
        if (!adapter->trial_pause_workitem) status = NDIS_STATUS_RESOURCES;
    }
#endif
    if (status == NDIS_STATUS_SUCCESS)
        status = KvpInstancePublishWithIdentity(&g_instances, &adapter->instance_entry,
                                    parameters->NetLuid.Value, adapter,
                                    adapter->instance_id, adapter->current_mac);
    if (status == NDIS_STATUS_SUCCESS) return status;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    if (adapter->trial_pause_workitem) NdisFreeIoWorkItem(adapter->trial_pause_workitem);
    if (adapter->trial_link_initialized) KvpLinkOwnerTrialDestroy(&adapter->trial_link_owner);
#endif
    KvpResourcesDestroy(&adapter->resources);
#if defined(KVP_LAB_LINK_MODEL_WIRED) && KVP_LAB_LINK_MODEL_WIRED
    KvpLinkAdmissionRemove(&adapter->link_admission);
    KvpLinkAdmissionDestroy(&adapter->link_admission);
#endif
    KvpReleaseInstanceId(adapter, adapter->instance_id);
    KvpReleaseMac(adapter);
    NdisFreeSpinLock(&adapter->send_lock);
    ExFreePoolWithTag(adapter, KVP_ADAPTER_TAG);
    return status;
}

_Use_decl_annotations_
VOID KvpHalt(NDIS_HANDLE context, NDIS_HALT_ACTION action)
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    NDIS_STATUS withdrawal_status;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    BOOLEAN link_drained;
#endif
    UNREFERENCED_PARAMETER(action);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    /* Close link admission before any possibly blocking rundown in Halt. */
    KvpLinkOwnerTrialStop(&adapter->trial_link_owner);
#endif
#if defined(KVP_LAB_LINK_MODEL_WIRED) && KVP_LAB_LINK_MODEL_WIRED
    KvpLinkAdmissionRemove(&adapter->link_admission);
#endif
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    NdisAcquireSpinLock(&adapter->send_lock);
    adapter->stopping = TRUE;
    NdisReleaseSpinLock(&adapter->send_lock);
    KvpDataCandidateStopByInstance(&adapter->instance_entry);
#endif
    KvpDrainSends(adapter);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    /* Candidate only: permanently reject/purge copies before adapter rundown.
     * Control-session unpublication and NDIS reentrancy are still unproven. */
    KvpNdisQueueClose(adapter->resources.tx);
#endif
    /* Keep the LUID reserved until users have drained, before freeing adapter. */
    withdrawal_status = KvpInstanceWithdrawAndDrain(&g_instances, &adapter->instance_entry);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    link_drained = KvpLinkOwnerTrialRevocationDrained(&adapter->trial_link_owner);
    KvpLinkOwnerTrialDestroy(&adapter->trial_link_owner);
    if (adapter->trial_pause_workitem) NdisFreeIoWorkItem(adapter->trial_pause_workitem);
#endif
    KvpReleaseInstanceId(adapter, adapter->instance_id);
    KvpReleaseMac(adapter);
    KvpResourcesDestroy(&adapter->resources);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    /* Independent terminal proof survives adapter storage. No FILE_OBJECT or
     * session pointer is retained, and no new generation can match it. */
    if (withdrawal_status == NDIS_STATUS_SUCCESS && link_drained)
        (VOID)KvpInstanceRecordHaltDrain(&g_instances, &adapter->instance_entry);
#else
    UNREFERENCED_PARAMETER(withdrawal_status);
#endif
#if defined(KVP_LAB_LINK_MODEL_WIRED) && KVP_LAB_LINK_MODEL_WIRED
    KvpLinkAdmissionDestroy(&adapter->link_admission);
#endif
    NdisFreeSpinLock(&adapter->send_lock);
    ExFreePoolWithTag(adapter, KVP_ADAPTER_TAG);
}

_Use_decl_annotations_
VOID KvpUnload(PDRIVER_OBJECT driver)
{
    UNREFERENCED_PARAMETER(driver);
    KvpControlDeregisterLab(&g_control_device);
    NdisMDeregisterMiniportDriver(g_driver_handle);
    KvpInstanceRegistryDestroy(&g_instances);
    NdisFreeSpinLock(&g_adapter_lock);
}

_Use_decl_annotations_
NDIS_STATUS KvpPause(NDIS_HANDLE context, PNDIS_MINIPORT_PAUSE_PARAMETERS parameters)
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    UNREFERENCED_PARAMETER(parameters);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    {
        BOOLEAN pending;
        /* The sentinel prevents the last sender from completing Pause while
         * the callback still revokes publication and accesses its adapter. */
        NdisAcquireSpinLock(&adapter->send_lock);
        adapter->stopping = TRUE;
        if (adapter->sends_active++ == 0) KeClearEvent(&adapter->sends_drained);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        ++adapter->sends_active;
        adapter->trial_pause_ref.owner_address = &adapter->trial_pause_ref;
        adapter->trial_pause_ref.adapter = adapter;
        adapter->trial_pause_ref.resources = &adapter->resources;
        adapter->trial_pause_ref.miniport = adapter->miniport_handle;
#endif
        NdisReleaseSpinLock(&adapter->send_lock);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        {
            int link_pending = KvpLinkOwnerTrialBeginPause(&adapter->trial_link_owner,
                KvpTrialLinkPauseDrained, adapter);
            if (link_pending == 0) KvpTrialLinkPauseDrained(adapter);
            /* A duplicate registration is an invariant failure: retain the
             * reference and leave Pause pending rather than free live state. */
        }
#endif
#if defined(KVP_LAB_LINK_MODEL_WIRED) && KVP_LAB_LINK_MODEL_WIRED
        KvpLinkAdmissionInvalidate(&adapter->link_admission);
#endif
        KvpDataCandidateStopByInstance(&adapter->instance_entry);
        NdisAcquireSpinLock(&adapter->send_lock);
        if (--adapter->sends_active == 0) KeSetEvent(&adapter->sends_drained, IO_NO_INCREMENT, FALSE);
        pending = (BOOLEAN)(adapter->sends_active != 0);
        adapter->pause_pending = pending;
        NdisReleaseSpinLock(&adapter->send_lock);
        if (pending) return NDIS_STATUS_PENDING;
        KvpNdisQueueClear(adapter->resources.tx);
        return NDIS_STATUS_SUCCESS;
    }
#else
#if defined(KVP_LAB_LINK_MODEL_WIRED) && KVP_LAB_LINK_MODEL_WIRED
    KvpLinkAdmissionInvalidate(&adapter->link_admission);
#endif
    KvpDrainSends(adapter);
    return NDIS_STATUS_SUCCESS;
#endif
}

_Use_decl_annotations_
NDIS_STATUS KvpRestart(NDIS_HANDLE context, PNDIS_MINIPORT_RESTART_PARAMETERS parameters)
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    NDIS_STATUS status = NDIS_STATUS_SUCCESS;
    UNREFERENCED_PARAMETER(parameters);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    if (!adapter->trial_pause_workitem) {
        adapter->trial_pause_workitem = NdisAllocateIoWorkItem(adapter->miniport_handle);
        if (!adapter->trial_pause_workitem) return NDIS_STATUS_RESOURCES;
    }
#endif
    NdisAcquireSpinLock(&adapter->send_lock);
    if (adapter->removed) status = NDIS_STATUS_FAILURE;
#if !defined(KVP_LAB_DATA_CANDIDATE) || !KVP_LAB_DATA_CANDIDATE
    else adapter->stopping = FALSE;
#endif
    NdisReleaseSpinLock(&adapter->send_lock);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    /* NDIS does not issue sends during Restart. Keep TX stopped until the
     * instance barrier is reopened, and roll it back on surprise removal. */
    if (status == NDIS_STATUS_SUCCESS) {
        status = KvpDataCandidateResumeByInstance(&adapter->instance_entry);
        if (status == NDIS_STATUS_SUCCESS) {
            NdisAcquireSpinLock(&adapter->send_lock);
            if (adapter->removed) status = NDIS_STATUS_FAILURE;
            else adapter->stopping = FALSE;
            NdisReleaseSpinLock(&adapter->send_lock);
            if (status != NDIS_STATUS_SUCCESS)
                KvpDataCandidateStopByInstance(&adapter->instance_entry);
        } else status = NDIS_STATUS_FAILURE;
    }
#endif
#if defined(KVP_LAB_LINK_MODEL_WIRED) && KVP_LAB_LINK_MODEL_WIRED
    /* Restart alone never proves QUIC: the new epoch has zero admission flags. */
    if (status == NDIS_STATUS_SUCCESS &&
        KvpLinkAdmissionResume(&adapter->link_admission) == 0) {
        NdisAcquireSpinLock(&adapter->send_lock);
        adapter->stopping = TRUE;
        NdisReleaseSpinLock(&adapter->send_lock);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
        KvpDataCandidateStopByInstance(&adapter->instance_entry);
#endif
        status = NDIS_STATUS_FAILURE;
    }
#endif
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    if (status == NDIS_STATUS_SUCCESS && !KvpLinkOwnerTrialResume(&adapter->trial_link_owner)) {
        NdisAcquireSpinLock(&adapter->send_lock);
        adapter->stopping = TRUE;
        NdisReleaseSpinLock(&adapter->send_lock);
        KvpDataCandidateStopByInstance(&adapter->instance_entry);
        KvpLinkAdmissionInvalidate(&adapter->link_admission);
        status = NDIS_STATUS_FAILURE;
    }
#endif
    return status;
}

_Use_decl_annotations_
NDIS_STATUS KvpOidRequest(NDIS_HANDLE context, PNDIS_OID_REQUEST request)
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    BOOLEAN removed;
    if (adapter == NULL || request == NULL) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&adapter->send_lock);
    removed = adapter->removed;
    NdisReleaseSpinLock(&adapter->send_lock);
    if (removed) return NDIS_STATUS_NOT_ACCEPTED;
    if (request->RequestType == NdisRequestSetInformation) {
        return KvpOidSet(&adapter->resources.oid, request->DATA.SET_INFORMATION.Oid,
                         request->DATA.SET_INFORMATION.InformationBuffer,
                         request->DATA.SET_INFORMATION.InformationBufferLength,
                         &request->DATA.SET_INFORMATION.BytesRead,
                         &request->DATA.SET_INFORMATION.BytesNeeded);
    }
    if (request->RequestType == NdisRequestQueryInformation) {
        return KvpOidQuery(&adapter->resources.oid, request->DATA.QUERY_INFORMATION.Oid,
                           request->DATA.QUERY_INFORMATION.InformationBuffer,
                           request->DATA.QUERY_INFORMATION.InformationBufferLength,
                           &request->DATA.QUERY_INFORMATION.BytesWritten,
                           &request->DATA.QUERY_INFORMATION.BytesNeeded);
    }
    return NDIS_STATUS_NOT_SUPPORTED;
}

_Use_decl_annotations_
VOID KvpSend(NDIS_HANDLE context, PNET_BUFFER_LIST lists, NDIS_PORT_NUMBER port, ULONG flags)
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    PNET_BUFFER_LIST entry;
    PNET_BUFFER buffer;
    BOOLEAN removed;
    ULONG complete_flags = 0;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    BOOLEAN stopped, counter_full = FALSE, tracked = FALSE, complete_pause = FALSE, tx_reserved = FALSE, tx_ready = FALSE;
    NDIS_HANDLE completion_handle;
    KVP_NDIS_QUEUE *purge_queue = NULL;
    KVP_SESSION_RESERVATION_LAB tx_reservation;
    KVP_ADAPTER_DATA_VIEW_LAB view;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    KVP_TRIAL_EFFECT_LAB *tx_effect=NULL;
#endif
    NdisZeroMemory(&tx_reservation,sizeof(tx_reservation));
    NdisZeroMemory(&view,sizeof(view));
#endif
    UNREFERENCED_PARAMETER(port);
    NdisAcquireSpinLock(&adapter->send_lock);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    if (!adapter->stopping && adapter->sends_active < ~(ULONG)0 - 2) {
        if (adapter->sends_active++ == 0) KeClearEvent(&adapter->sends_drained);
        tracked = TRUE;
    } else if (!adapter->stopping) counter_full = TRUE;
    completion_handle = adapter->miniport_handle;
#else
    if (adapter->sends_active++ == 0) KeClearEvent(&adapter->sends_drained);
#endif
    removed = adapter->removed;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    stopped = adapter->stopping;
#endif
    NdisReleaseSpinLock(&adapter->send_lock);
    /* Standard build and unavailable candidate path both reject all NBLs. */
    KvpNdisRejectSendChain(lists);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    if (tracked && !stopped && !removed && KvpDataCandidateTxAcquire(&adapter->instance_entry,&tx_reservation)) {
        tx_reserved = TRUE;
        if (tx_reservation.instance != NULL &&
            KvpAdapterCandidateResolve(tx_reservation.instance,&view) &&
            view.resources == &adapter->resources && view.miniport == completion_handle) {
            /* Session acquisition is not the admission point: serialize the
             * final TX decision with the Pause transition after acquisition. */
            NdisAcquireSpinLock(&adapter->send_lock);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
            /* This is only a cheap adapter snapshot. The typed effect below
             * requires the exact committed owner and live pump deadlines
             * before a queue push can succeed. */
            tx_ready = (BOOLEAN)(!adapter->stopping && !adapter->removed);
#else
            tx_ready = (BOOLEAN)(!adapter->stopping && !adapter->removed);
#endif
            NdisReleaseSpinLock(&adapter->send_lock);
        }
    }
#endif
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    if(tx_ready) {
        tx_effect=(KVP_TRIAL_EFFECT_LAB *)ExAllocatePool2(POOL_FLAG_NON_PAGED,sizeof(*tx_effect),KVP_TRIAL_EFFECT_TAG);
        if(!tx_effect) tx_ready=FALSE;
        else {
            NdisZeroMemory(tx_effect,sizeof(*tx_effect));
            if(!KvpDataCandidateEffectAcquireTrial(tx_reservation.session,tx_reservation.instance,KVP_LINK_EFFECT_TX_TRIAL,tx_effect)) {
                ExFreePoolWithTag(tx_effect,KVP_TRIAL_EFFECT_TAG); tx_effect=NULL; tx_ready=FALSE;
            } else if(!KvpDataCandidateEffectCurrentTrial(tx_effect)) tx_ready=FALSE;
        }
    }
#endif
    for (entry = lists; entry != NULL; entry = NET_BUFFER_LIST_NEXT_NBL(entry)) {
        if (removed)
            NET_BUFFER_LIST_STATUS(entry) = NDIS_STATUS_NOT_ACCEPTED;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
        else if (counter_full)
            NET_BUFFER_LIST_STATUS(entry) = NDIS_STATUS_RESOURCES;
        else if (tx_ready) {
            NDIS_STATUS queue_status;
            /* All NB in one NBL are copied atomically; no NBL is retained.
             * SUCCESS reports local queue acceptance, not tunnel delivery.
             * The trial typed effect requires a live owner and pump deadlines;
             * a stranded queue must not report send. */
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
            queue_status = KvpNdisQueuePushNblTrial(tx_effect->resources->tx,entry,&tx_effect->tuple,tx_effect->number);
#else
            queue_status = KvpNdisQueuePushNbl(view.resources->tx,entry);
#endif
            if (queue_status != NDIS_STATUS_SUCCESS && queue_status != NDIS_STATUS_PAUSED &&
                queue_status != NDIS_STATUS_RESOURCES && queue_status != NDIS_STATUS_INVALID_LENGTH)
                queue_status = NDIS_STATUS_FAILURE;
            NET_BUFFER_LIST_STATUS(entry) = queue_status;
        }
#endif
        if (NET_BUFFER_LIST_STATUS(entry) != NDIS_STATUS_SUCCESS) {
            for (buffer = NET_BUFFER_LIST_FIRST_NB(entry); buffer != NULL;
                 buffer = NET_BUFFER_NEXT_NB(buffer))
                KvpOidRecordTxDiscard(&adapter->resources.oid);
        }
    }
    if ((flags & NDIS_SEND_FLAGS_DISPATCH_LEVEL) != 0)
        complete_flags |= NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    /* Queue copying is finished. Release session/PnP before SendComplete so
     * reentrant CLEANUP/REVOKE cannot wait for this callback's own token. */
    if (tx_reserved) KvpDataCandidateTxRelease(&tx_reservation);
    NdisMSendNetBufferListsComplete(completion_handle, lists, complete_flags);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    /* The NBL chain belongs to NDIS now. No NBL access follows; the detached
     * effect and pin stay live through SendComplete, without file/session. */
    if(tx_effect && KvpDriverTrialEffectDispose(tx_effect)!=NDIS_STATUS_SUCCESS) return;
#endif
    /* A send rejected after stopping was not counted and has no session ref;
     * NDIS can reenter Halt here, so do not touch its adapter after completion. */
    if (!tracked) return;
    NdisAcquireSpinLock(&adapter->send_lock);
    if (--adapter->sends_active == 0) {
        KeSetEvent(&adapter->sends_drained, IO_NO_INCREMENT, FALSE);
        if (adapter->pause_pending) {
            adapter->pause_pending = FALSE;
            purge_queue = adapter->resources.tx;
            complete_pause = TRUE;
        }
    }
    NdisReleaseSpinLock(&adapter->send_lock);
    if (complete_pause) {
        /* All previously admitted send effects have drained. The queue is
         * purged before completing Pause. No adapter access follows NDIS. */
        KvpNdisQueueClear(purge_queue);
        NdisMPauseComplete(completion_handle);
    }
#else
    NdisMSendNetBufferListsComplete(adapter->miniport_handle, lists, complete_flags);
    NdisAcquireSpinLock(&adapter->send_lock);
    if (--adapter->sends_active == 0) KeSetEvent(&adapter->sends_drained, IO_NO_INCREMENT, FALSE);
    NdisReleaseSpinLock(&adapter->send_lock);
#endif
}

_Use_decl_annotations_
VOID KvpReturn(NDIS_HANDLE context, PNET_BUFFER_LIST lists, ULONG flags)
{
    /* Unreachable: this scaffold never indicates receive buffers to NDIS. */
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(lists);
    UNREFERENCED_PARAMETER(flags);
}

_Use_decl_annotations_
VOID KvpCancelSend(NDIS_HANDLE context, PVOID cancel_id)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(cancel_id);
}

_Use_decl_annotations_
VOID KvpCancelOidRequest(NDIS_HANDLE context, PVOID request_id)
{
    /* No OID request is ever pended by this scaffold. */
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(request_id);
}

_Use_decl_annotations_
VOID KvpDevicePnpEvent(NDIS_HANDLE context, PNET_DEVICE_PNP_EVENT event)
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    if (event != NULL && event->DevicePnPEvent == NdisDevicePnPEventSurpriseRemoved) {
        NdisAcquireSpinLock(&adapter->send_lock);
        adapter->removed = TRUE;
        adapter->stopping = TRUE;
        NdisReleaseSpinLock(&adapter->send_lock);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        KvpLinkOwnerTrialRemove(&adapter->trial_link_owner);
#endif
#if defined(KVP_LAB_LINK_MODEL_WIRED) && KVP_LAB_LINK_MODEL_WIRED
        KvpLinkAdmissionRemove(&adapter->link_admission);
#endif
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
        KvpDataCandidateStopByInstance(&adapter->instance_entry);
#endif
    }
}

_Use_decl_annotations_
VOID KvpShutdown(NDIS_HANDLE context, NDIS_SHUTDOWN_ACTION action)
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    /* Bugcheck callbacks can run above DISPATCH_LEVEL with frozen CPUs. */
    if (action == NdisShutdownBugCheck) return;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    /* Stop link admission before shutdown can race a timer indication. */
    KvpLinkOwnerTrialStop(&adapter->trial_link_owner);
    /* A stopped link alone must not leave the published lease usable. */
    KvpDataCandidateStopByInstance(&adapter->instance_entry);
#endif
#if defined(KVP_LAB_LINK_MODEL_WIRED) && KVP_LAB_LINK_MODEL_WIRED
    KvpLinkAdmissionInvalidate(&adapter->link_admission);
#endif
    NdisAcquireSpinLock(&adapter->send_lock);
    adapter->stopping = TRUE;
    NdisReleaseSpinLock(&adapter->send_lock);
}
