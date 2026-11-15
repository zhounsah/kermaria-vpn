/* LAB_ONLY. Standard data IOCTLs stay closed. The isolated candidate has
 * a separate unqualified data path and must not be installed. */
#include "kvp_control_device_lab.h"
#include "kvp_caps_lab.h"
#include "kvp_file_binding_lab.h"
#include "kvp_session_state_lab.h"
#include "kvp_ipc_contract_lab.h"
#include "kvp_data_bridge_contract_lab.h"
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
#include "kvp_readiness_contract_trial_lab.h"
#endif
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
#include "ndis_data_candidate_lab.h"
#include "ndis_receive_lab.h"
#include "kvp_rx_retirement_lab.h"
#include "ndis_rx_worker_lab.h"
#endif
#if defined(KVP_DATA_V2) && KVP_DATA_V2
#if !defined(KVP_LAB_DATA_CANDIDATE) || !KVP_LAB_DATA_CANDIDATE || !defined(KVP_LAB_REALDATA_TRIAL) || !KVP_LAB_REALDATA_TRIAL
#error KVP_DATA_V2 requires the isolated DATA_TRIAL candidate
#endif
#include "kvp_data_v2_lab.h"
#include "kvp_notification_lab.h"
#include "ndis_rx_batch_lab.h"
#endif
#define KVP_CONTROL_FILE_TAG 'fPvK'
#define KVP_CONTROL_OWNER_TAG 'oPvK'
typedef struct _KVP_CONTROL_FILE_LAB {
    EX_RUNDOWN_REF dispatches;
    KVP_FILE_BINDING_LAB binding;
    KVP_SESSION_STATE_LAB session;
    int has_session;
    int revoke_in_progress, revoke_completed;
    UCHAR revoke_nonce[16];
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    int candidate_purged; /* file_lock; terminal once effects have drained */
    ULONG candidate_rx_active; /* file_lock; bounds allocations and indications */
    KVP_RX_RETIREMENT_LAB *candidate_owner; /* independent nonpaged storage */
    int candidate_command_busy; /* file_lock; serializes KVA1/KVR1/KVX1 */
    int candidate_data_ready; /* file_lock; set only after KVA1 publication */
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    NDIS_SPIN_LOCK admission_lock; /* serializes KVL1 with terminal control transitions */
    int recovery_ready; /* file_lock; exact claim recovered on this FILE_OBJECT */
    int pumps_ready; /* file_lock; fresh KPH1 samples, never data permission */
    int recovery_closing; /* file_lock; CLEANUP wins against a late bind reply */
    int recovery_in_progress; /* file_lock; denies KVA1 until KBR0 is complete */
    ULONG pump_mask; /* file_lock; logical probes only, never data permission */
    ULONG64 pump_luid, pump_generation, pump_epoch;
    ULONG64 pump_seen_tx, pump_seen_rx; /* file_lock; monotonic presence samples */
    ULONG64 active_admission_number; /* file_lock; zero until committed KVL0 */
    UCHAR pump_nonce[16];
    int pump_terminal; /* file_lock; cancel/revoke/cleanup forbid resurrection */
#endif
#endif
#if defined(KVP_DATA_V2) && KVP_DATA_V2
    ULONG64 v2_counters[KVP_DATA_V2_COUNTERS]; /* g_control->file_lock */
#endif
} KVP_CONTROL_FILE_LAB;
static DRIVER_DISPATCH KvpControlDispatch;
static PDRIVER_DISPATCH g_dispatch[IRP_MJ_MAXIMUM_FUNCTION + 1];
/* Static control storage must survive until the driver's actual unload. */
static KVP_CONTROL_DEVICE_LAB *g_control;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
/* Caller holds file_lock; no pending IRP or borrowed resource to release. */
static VOID KvpControlPumpClearLocked(KVP_CONTROL_FILE_LAB *file)
{
    file->pump_mask=0; file->pump_luid=file->pump_generation=file->pump_epoch=0;
    file->pump_seen_tx=file->pump_seen_rx=0;
    NdisZeroMemory(file->pump_nonce,16);
    file->pumps_ready=0;
    file->active_admission_number=0;
}
#define KVP_PUMP_PRESENCE_MAX_AGE_100NS 10000000ULL
static BOOLEAN KvpControlPumpPresenceCurrentLocked(const KVP_CONTROL_FILE_LAB *file, ULONG64 now)
{
    return (BOOLEAN)(file->pump_mask==3 && file->pump_seen_tx && file->pump_seen_rx &&
        now>=file->pump_seen_tx && now>=file->pump_seen_rx &&
        now-file->pump_seen_tx<=KVP_PUMP_PRESENCE_MAX_AGE_100NS &&
        now-file->pump_seen_rx<=KVP_PUMP_PRESENCE_MAX_AGE_100NS);
}
/* Snapshot only. The typed effect acquisition in DataPreflight is the final
 * authority against a concurrent KPC1, Pause, expiry or CLEANUP. */
static BOOLEAN KvpControlDataArmedTrial(KVP_CONTROL_FILE_LAB *file)
{
    ULONG64 qpc=0, now;
    BOOLEAN ready;
    NdisAcquireSpinLock(&file->admission_lock);
    NdisAcquireSpinLock(&g_control->file_lock);
    now=KeQueryInterruptTimePrecise(&qpc);
    ready=(BOOLEAN)(file->has_session && file->candidate_data_ready &&
        file->recovery_ready && !file->recovery_closing && !file->pump_terminal &&
        !file->revoke_in_progress && !file->revoke_completed &&
        file->active_admission_number && file->pumps_ready &&
        KvpControlPumpPresenceCurrentLocked(file,now));
    if (!ready) file->pumps_ready=0;
    NdisReleaseSpinLock(&g_control->file_lock);
    NdisReleaseSpinLock(&file->admission_lock);
    return ready;
}
#endif

#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
/* The effective service SID is the trust boundary for QUIC/pump attestations;
 * the kernel does not authenticate QUIC. An ACK is possible only after the
 * exact owner commits and an authoritative restart fence has been established.
 * The recovery bind alone cannot attest live TX/RX pumps. */
static NTSTATUS KvpControlReadinessTrial(KVP_CONTROL_FILE_LAB *file, PIRP irp,
                                         ULONG input_length, ULONG output_length)
{
    KVP_READINESS_REQUEST_TRIAL_LAB request;
    KVP_SESSION_RESERVATION_LAB reservation = {0};
    KVP_INSTANCE_ENTRY_LAB *entry;
    ULONG64 deadline = 0, admission_number = 0;
    int has_session, recovered, pumps, reserved, data_paths_ready=0;
    ULONG64 tx_deadline=0, rx_deadline=0;
    KVP_ADAPTER_DATA_VIEW_LAB view = {0};
    ULONG64 qpc=0, now=0;
    NTSTATUS status = STATUS_ACCESS_DENIED;
    UCHAR *buffer = (UCHAR *)irp->AssociatedIrp.SystemBuffer;
    if (!buffer || output_length != KVP_READINESS_ACK_V1_SIZE || !KvpReadinessParseTrialV1(
            (const UCHAR *)irp->AssociatedIrp.SystemBuffer, input_length, &request))
        return STATUS_INVALID_PARAMETER;
    NdisAcquireSpinLock(&file->admission_lock);
    NdisAcquireSpinLock(&g_control->file_lock);
    has_session = file->has_session && file->candidate_data_ready &&
        !file->recovery_closing && !file->pump_terminal &&
        !file->revoke_in_progress && !file->revoke_completed;
    recovered = file->recovery_ready;
    if (file->pumps_ready) now=KeQueryInterruptTimePrecise(&qpc);
    pumps = file->pumps_ready && KvpControlPumpPresenceCurrentLocked(file,now);
    if (!pumps) file->pumps_ready=0;
    if (pumps && file->pump_seen_tx <= ~(ULONG64)0-KVP_PUMP_PRESENCE_MAX_AGE_100NS &&
        file->pump_seen_rx <= ~(ULONG64)0-KVP_PUMP_PRESENCE_MAX_AGE_100NS) {
        tx_deadline=file->pump_seen_tx+KVP_PUMP_PRESENCE_MAX_AGE_100NS;
        rx_deadline=file->pump_seen_rx+KVP_PUMP_PRESENCE_MAX_AGE_100NS;
    } else pumps=0;
    reserved = file->pump_mask==3 && file->pump_luid==request.luid &&
        file->pump_generation==request.instance_generation &&
        file->pump_epoch==request.availability_epoch &&
        RtlCompareMemory(file->pump_nonce,request.lease_nonce,16)==16;
    NdisReleaseSpinLock(&g_control->file_lock);
    if (!has_session) {
        NdisReleaseSpinLock(&file->admission_lock);
        NdisZeroMemory(&request,sizeof(request)); return status;
    }
    entry = KvpFileBindingAcquire(&file->binding);
    if (!entry) {
        NdisReleaseSpinLock(&file->admission_lock);
        NdisZeroMemory(&request,sizeof(request)); return status;
    }
    if (KvpDataCandidateTxAcquire(entry, &reservation)) {
        data_paths_ready=KvpAdapterCandidateResolve(entry,&view) && view.resources &&
            view.resources->initialized && view.resources->tx && view.resources->rx_nbl_pool &&
            view.miniport && file->candidate_owner &&
            KvpRxRetirementPhase(file->candidate_owner)==KVP_RX_RETIRE_LIVE;
        /* Keep the terminal lease observation even while recovery is absent;
         * a stale request must still seal its published owner. The commit
         * performs a second full validation under the common lock order. */
        if (reservation.session == &file->session && reservation.instance == entry &&
            KvpDataCandidateMatchReadinessTrial(&file->session,entry,request.luid,
                request.instance_generation,request.availability_epoch,request.lease_nonce,&deadline) &&
            recovered && pumps && reserved && data_paths_ready &&
            KvpDataCandidateCommitReadinessTrial(&file->session,entry,request.luid,
                request.instance_generation,request.availability_epoch,request.lease_nonce,
                request.kvp3_session_id,KVP_READINESS_V1_REQUIRED_FLAGS,
                tx_deadline,rx_deadline,&admission_number,&deadline)) {
            /* All parameters were checked before commit. Encoding is infallible
             * for the nonzero committed values and the exact output size. */
            if (KvpReadinessEncodeAckTrialV1(&request,deadline,admission_number,buffer,output_length)) {
                NdisAcquireSpinLock(&g_control->file_lock);
                file->active_admission_number=admission_number;
                NdisReleaseSpinLock(&g_control->file_lock);
                irp->IoStatus.Information = KVP_READINESS_ACK_V1_SIZE;
                status = STATUS_SUCCESS;
            } else (VOID)KvpSessionStateRevoke(&file->session);
        }
        KvpDataCandidateTxRelease(&reservation);
    }
    KvpFileBindingRelease(&file->binding, entry);
    NdisReleaseSpinLock(&file->admission_lock);
    NdisZeroMemory(&request, sizeof(request));
    return status;
}
#endif

/* Wire formats use fixed byte offsets and little-endian integers, never C
 * struct layout. They select an instance, not an organization authorization. */
static ULONG64 KvpControlRead64(const UCHAR *p)
{
    ULONG i;
    ULONG64 value = 0;
    for (i = 0; i < 8; ++i) value |= ((ULONG64)p[i]) << (i * 8);
    return value;
}
static VOID KvpControlWrite64(UCHAR *p, ULONG64 value)
{
    ULONG i;
    for (i = 0; i < 8; ++i) p[i] = (UCHAR)(value >> (i * 8));
}
static BOOLEAN KvpControlHeader(const UCHAR *p, const char *magic, UCHAR version)
{
    return (BOOLEAN)(p[0] == (UCHAR)magic[0] && p[1] == (UCHAR)magic[1] &&
        p[2] == (UCHAR)magic[2] && p[3] == (UCHAR)magic[3] &&
        p[4] == version && p[5] == 0 && p[6] == 0 && p[7] == 0);
}
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
/* Synchronous reservation and direction presence sample. No IRP or borrowed
 * adapter pointer survives either call. A sample expires; it is not proof of
 * a pending data IOCTL, QUIC delivery or a permanently runnable worker. */
static NTSTATUS KvpControlPumpReservationTrial(KVP_CONTROL_FILE_LAB *file, PIRP irp,
    ULONG code, ULONG input_length, ULONG output_length)
{
    UCHAR *buffer = (UCHAR *)irp->AssociatedIrp.SystemBuffer;
    KVP_INSTANCE_ENTRY_LAB *entry;
    KVP_SESSION_RESERVATION_LAB reservation = {0};
    KVP_ADAPTER_DATA_VIEW_LAB view = {0};
    ULONG64 luid, generation, epoch, deadline = 0;
    ULONG direction, i;
    ULONG64 qpc=0, now;
    int presence = code==KVP_IOCTL_PUMP_PRESENCE_TRIAL_LAB;
    int ready;
    int matched=0;
    int revoke_owner=0;
    ULONG64 active_number=0, heartbeat_deadline=0;
    NTSTATUS status = STATUS_ACCESS_DENIED;
    if (!buffer || output_length != 0) return STATUS_INVALID_PARAMETER;
    if (code == KVP_IOCTL_PUMP_CANCEL_TRIAL_LAB) {
        KVP_SESSION_SNAPSHOT_LAB snapshot;
        int lease_matches=0;
        if (input_length != 24 || !KvpControlHeader(buffer,"KPC1",1)) return STATUS_INVALID_PARAMETER;
        NdisAcquireSpinLock(&file->admission_lock);
        NdisAcquireSpinLock(&g_control->file_lock);
        ready=file->has_session;
        NdisReleaseSpinLock(&g_control->file_lock);
        if (!ready) { NdisReleaseSpinLock(&file->admission_lock); return status; }
        if (KvpSessionLeaseInspect(&file->session.lease,&snapshot)==NDIS_STATUS_SUCCESS)
            lease_matches=RtlCompareMemory(snapshot.nonce,buffer+8,16)==16;
        NdisAcquireSpinLock(&g_control->file_lock);
        if (lease_matches || (file->pump_mask && RtlCompareMemory(file->pump_nonce,buffer+8,16)==16)) {
            KvpControlPumpClearLocked(file);
            file->pump_terminal=1;
            status=STATUS_SUCCESS;
            revoke_owner=1;
        }
        NdisReleaseSpinLock(&g_control->file_lock);
        if (revoke_owner) KvpDataCandidateUnpublish(&file->session);
        NdisReleaseSpinLock(&file->admission_lock);
        NdisZeroMemory(&snapshot,sizeof(snapshot));
        return status;
    }
    if (input_length != 56 || !KvpControlHeader(buffer,presence ? "KPH1" : "KPR1",1) ||
        (buffer[8]!=1 && buffer[8]!=2)) return STATUS_INVALID_PARAMETER;
    for (i=9;i<16;++i) if (buffer[i]) return STATUS_INVALID_PARAMETER;
    direction=buffer[8]; luid=KvpControlRead64(buffer+16);
    generation=KvpControlRead64(buffer+24); epoch=KvpControlRead64(buffer+32);
    if (!luid || !generation || !epoch) return STATUS_INVALID_PARAMETER;
    NdisAcquireSpinLock(&g_control->file_lock);
    ready=file->has_session && file->candidate_data_ready && file->recovery_ready &&
        !file->recovery_closing && !file->pump_terminal &&
        !file->revoke_in_progress && !file->revoke_completed;
    NdisReleaseSpinLock(&g_control->file_lock);
    if (!ready) return status;
    entry=KvpFileBindingAcquire(&file->binding);
    if (!entry) return status;
    if (KvpDataCandidateTxAcquire(entry,&reservation)) {
        if (reservation.session==&file->session && reservation.instance==entry)
            matched=KvpDataCandidateMatchReadinessTrial(&file->session,entry,luid,generation,epoch,buffer+40,&deadline);
        if (matched &&
            KvpAdapterCandidateResolve(entry,&view) && view.resources && view.resources->initialized &&
            view.resources->tx && view.resources->rx_nbl_pool && view.miniport &&
            file->candidate_owner && KvpRxRetirementPhase(file->candidate_owner)==KVP_RX_RETIRE_LIVE) {
            NdisAcquireSpinLock(&file->admission_lock);
            NdisAcquireSpinLock(&g_control->file_lock);
            if (file->has_session && file->candidate_data_ready && file->recovery_ready &&
                !file->recovery_closing && !file->pump_terminal &&
                !file->revoke_in_progress && !file->revoke_completed) {
                if (!file->pump_mask && !presence) {
                    file->pump_mask=0; file->pump_luid=luid;
                    file->pump_generation=generation; file->pump_epoch=epoch;
                    NdisMoveMemory(file->pump_nonce,buffer+40,16);
                }
                if (file->pump_mask || !presence) {
                    if (file->pump_luid==luid && file->pump_generation==generation &&
                        file->pump_epoch==epoch && RtlCompareMemory(file->pump_nonce,buffer+40,16)==16 &&
                        (presence ? (file->pump_mask & direction) : !(file->pump_mask & direction))) {
                        if (presence) {
                            now=KeQueryInterruptTimePrecise(&qpc);
                            if (now && now <= ~(ULONG64)0-KVP_PUMP_PRESENCE_MAX_AGE_100NS) {
                                if (direction==1) file->pump_seen_tx=now; else file->pump_seen_rx=now;
                                file->pumps_ready=KvpControlPumpPresenceCurrentLocked(file,now);
                                active_number=file->active_admission_number;
                                heartbeat_deadline=now+KVP_PUMP_PRESENCE_MAX_AGE_100NS;
                                if (heartbeat_deadline > deadline) heartbeat_deadline=deadline;
                                status=STATUS_SUCCESS;
                            }
                        } else {
                            file->pump_mask |= direction;
                            if (direction==1) file->pump_seen_tx=0; else file->pump_seen_rx=0;
                            file->pumps_ready=0;
                            status=STATUS_SUCCESS;
                        }
                    }
                }
            }
            NdisReleaseSpinLock(&g_control->file_lock);
            if (status==STATUS_SUCCESS && presence && active_number &&
                !KvpDriverTrialPumpHeartbeat(entry,&file->binding,&file->session,
                    buffer+40,direction,heartbeat_deadline)) {
                NdisAcquireSpinLock(&g_control->file_lock);
                file->pumps_ready=0; file->active_admission_number=0;
                NdisReleaseSpinLock(&g_control->file_lock);
                KvpDataCandidateUnpublish(&file->session);
                status=STATUS_ACCESS_DENIED;
            }
            NdisReleaseSpinLock(&file->admission_lock);
        }
        KvpDataCandidateTxRelease(&reservation);
    }
    KvpFileBindingRelease(&file->binding,entry);
    if (presence && !matched) {
        /* A matching old worker loses presence after Pause, expiry or owner
         * revocation. Keep the nonce so its KPC1 can still cancel the claim. */
        NdisAcquireSpinLock(&file->admission_lock);
        NdisAcquireSpinLock(&g_control->file_lock);
        if (file->pump_mask && file->pump_luid==luid && file->pump_generation==generation &&
            file->pump_epoch==epoch && RtlCompareMemory(file->pump_nonce,buffer+40,16)==16) {
            file->pump_seen_tx=file->pump_seen_rx=0;
            file->pumps_ready=0;
            file->active_admission_number=0;
            revoke_owner=1;
        }
        NdisReleaseSpinLock(&g_control->file_lock);
        if (revoke_owner) KvpDataCandidateUnpublish(&file->session);
        NdisReleaseSpinLock(&file->admission_lock);
    }
    return status;
}
/* Candidate epoch observation for the bound lease. Terminal lease detection
 * revokes publication/owner; success is never an admission and can be
 * invalidated before the IRP completes. */
static NTSTATUS KvpControlReadinessQueryTrial(KVP_CONTROL_FILE_LAB *file, PIRP irp,
                                              ULONG input_length, ULONG output_length)
{
    UCHAR *buffer = (UCHAR *)irp->AssociatedIrp.SystemBuffer;
    KVP_SESSION_RESERVATION_LAB reservation = {0};
    KVP_INSTANCE_ENTRY_LAB *entry;
    ULONG64 epoch = 0, deadline = 0;
    int has_session;
    NTSTATUS status = STATUS_ACCESS_DENIED;
    if (!buffer || input_length != 24 || output_length < 32 ||
        !KvpControlHeader(buffer, "KVE1", 1)) return STATUS_INVALID_PARAMETER;
    NdisAcquireSpinLock(&g_control->file_lock);
    has_session = file->has_session && file->candidate_data_ready;
    NdisReleaseSpinLock(&g_control->file_lock);
    if (!has_session) return status;
    entry = KvpFileBindingAcquire(&file->binding);
    if (!entry) return status;
    if (KvpDataCandidateTxAcquire(entry, &reservation)) {
        if (reservation.session == &file->session && reservation.instance == entry &&
            KvpDataCandidateQueryReadinessTrial(&file->session,entry,buffer + 8,&epoch,&deadline)) {
            buffer[0] = 'K'; buffer[1] = 'V'; buffer[2] = 'E'; buffer[3] = '0';
            buffer[4] = 1; buffer[5] = buffer[6] = buffer[7] = 0;
            KvpControlWrite64(buffer + 8, epoch);
            KvpControlWrite64(buffer + 16, entry->generation);
            KvpControlWrite64(buffer + 24, deadline);
            irp->IoStatus.Information = 32;
            status = STATUS_SUCCESS;
        }
        KvpDataCandidateTxRelease(&reservation);
    }
    KvpFileBindingRelease(&file->binding, entry);
    return status;
}
#endif
static NTSTATUS KvpControlInstanceRequest(KVP_CONTROL_FILE_LAB *file, PIRP irp,
    ULONG code, ULONG in_size, ULONG out_size)
{
    UCHAR *buffer = (UCHAR *)irp->AssociatedIrp.SystemBuffer;
    ULONG64 luid, generation;
    UCHAR id[16], mac[6];
    ULONG i;
    if (buffer == NULL) return STATUS_INVALID_PARAMETER;
    if (code == KVP_IOCTL_INSTANCE_IDENTITY_LAB) {
        if (in_size != 16 || out_size < 48 || !KvpControlHeader(buffer, "KVI2", 2))
            return STATUS_INVALID_PARAMETER;
        luid = KvpControlRead64(buffer + 8);
        if (KvpInstanceQueryIdentity(file->binding.registry, luid, &generation, id, mac) != NDIS_STATUS_SUCCESS)
            return STATUS_NOT_FOUND;
        buffer[0] = 'K'; buffer[1] = 'V'; buffer[2] = 'O'; buffer[3] = '2';
        buffer[4] = 2; buffer[5] = buffer[6] = buffer[7] = 0;
        KvpControlWrite64(buffer + 8, luid); KvpControlWrite64(buffer + 16, generation);
        for (i = 0; i < 16; ++i) buffer[24 + i] = id[i];
        for (i = 0; i < 6; ++i) buffer[40 + i] = mac[i];
        buffer[46] = buffer[47] = 0;
        irp->IoStatus.Information = 48;
        return STATUS_SUCCESS;
    }
    if (code == KVP_IOCTL_INSTANCE_QUERY_LAB) {
        if (in_size != 16 || out_size < 24 || !KvpControlHeader(buffer, "KVI1", 1))
            return STATUS_INVALID_PARAMETER;
        luid = KvpControlRead64(buffer + 8);
        if (KvpInstanceQueryGeneration(file->binding.registry, luid, &generation) != NDIS_STATUS_SUCCESS)
            return STATUS_NOT_FOUND;
        buffer[0] = 'K'; buffer[1] = 'V'; buffer[2] = 'O'; buffer[3] = '1';
        buffer[4] = 1; buffer[5] = buffer[6] = buffer[7] = 0;
        KvpControlWrite64(buffer + 8, luid);
        KvpControlWrite64(buffer + 16, generation);
        irp->IoStatus.Information = 24;
        return STATUS_SUCCESS;
    }
    {
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    const int recovery = code == KVP_IOCTL_RECOVER_BIND_TRIAL_LAB;
    KVP_INSTANCE_ENTRY_LAB *entry;
    UCHAR instance_id[16], recovered_mac[6];
    ULONG64 observed_generation = 0;
    if (in_size != 24 || (recovery ? out_size != 48 : out_size != 0) ||
        !KvpControlHeader(buffer, recovery ? "KVB2" : "KVB1", recovery ? 2 : 1))
        return STATUS_INVALID_PARAMETER;
    if (recovery) {
        NdisAcquireSpinLock(&g_control->file_lock);
        if (file->recovery_in_progress || file->recovery_closing) {
            NdisReleaseSpinLock(&g_control->file_lock);
            return STATUS_ACCESS_DENIED;
        }
        file->recovery_in_progress = 1;
        NdisReleaseSpinLock(&g_control->file_lock);
    }
#else
    if (in_size != 24 || out_size != 0 || !KvpControlHeader(buffer, "KVB1", 1))
        return STATUS_INVALID_PARAMETER;
#endif
    luid = KvpControlRead64(buffer + 8);
    generation = KvpControlRead64(buffer + 16);
    if (KvpFileBindingBind(&file->binding, luid, generation) != NDIS_STATUS_SUCCESS)
        return STATUS_ACCESS_DENIED;
    if (KvpSessionStateInitialize(&file->session, &file->binding) != NDIS_STATUS_SUCCESS)
        return STATUS_ACCESS_DENIED;
    NdisAcquireSpinLock(&g_control->file_lock);
    file->has_session = 1;
    NdisReleaseSpinLock(&g_control->file_lock);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    if (recovery) {
        /* The new file holds the exclusive claim. The old file or independent
         * retirement owner cannot release it before draining session, queue
         * and RX effects; the link revocation fence covers TX/RX effects. */
        entry = KvpFileBindingAcquire(&file->binding);
        if (!entry) return STATUS_ACCESS_DENIED;
        if (!KvpDriverTrialLinkRevocationDrained(entry)) {
            KvpFileBindingRelease(&file->binding, entry);
            return STATUS_ACCESS_DENIED;
        }
        KvpFileBindingRelease(&file->binding, entry);
        if (KvpInstanceQueryIdentity(file->binding.registry, luid, &observed_generation,
                instance_id, recovered_mac) != NDIS_STATUS_SUCCESS || observed_generation != generation)
            return STATUS_ACCESS_DENIED;
        NdisAcquireSpinLock(&g_control->file_lock);
        if (file->recovery_closing) {
            NdisReleaseSpinLock(&g_control->file_lock);
            return STATUS_ACCESS_DENIED;
        }
        file->recovery_ready = 1;
        file->recovery_in_progress = 0;
        NdisReleaseSpinLock(&g_control->file_lock);
        buffer[0]='K'; buffer[1]='B'; buffer[2]='R'; buffer[3]='0';
        buffer[4]=1; buffer[5]=buffer[6]=buffer[7]=0;
        KvpControlWrite64(buffer+8,luid); KvpControlWrite64(buffer+16,generation);
        for(i=0;i<16;++i) buffer[24+i]=instance_id[i];
        for(i=0;i<6;++i) buffer[40+i]=recovered_mac[i];
        buffer[46]=buffer[47]=0;
        irp->IoStatus.Information=48;
    }
#endif
    return STATUS_SUCCESS;
    }
}
/* No adapter publishes a data gate. This is a fixed kernel resolver, not an
 * IOCTL input. Do not change it before Pause/NDIS lifetime and data drainage
 * are established and the session-to-gate binding is implemented. */
#if !defined(KVP_LAB_DATA_CANDIDATE) || !KVP_LAB_DATA_CANDIDATE
static struct _KVP_DATA_GATE_LAB *KvpControlResolveClosedLab(PVOID adapter)
{
    UNREFERENCED_PARAMETER(adapter);
    return NULL;
}
#endif
/* Authenticate and validate before data effects. Standard/candidate resolution
 * remains closed; REALDATA_TRIAL requires the committed armed owner. Stages carry a
 * typed effect with an independent PnP pin, never a FILE_OBJECT/session ref
 * across completion. NDIS/Halt/unload reentrancy remains unqualified. */
static NTSTATUS KvpControlDataPreflight(KVP_CONTROL_FILE_LAB *file, PIRP irp,
    ULONG code, ULONG input_length, ULONG output_length
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    , KVP_ADAPTER_PAUSE_TICKET_LAB *pause_ticket,
    KVP_RX_RETIREMENT_LAB **deferred_owner,
    KVP_RX_RETIREMENT_TICKET *deferred_stage
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    , KVP_TRIAL_EFFECT_LAB **deferred_tx, int data_gate
#endif
#endif
    )
{
    KVP_SESSION_RESERVATION_LAB reservation;
    KVP_SESSION_SNAPSHOT_LAB snapshot;
    KvpIpcBindingLab binding;
    KvpIpcRequestLab request;
    const UCHAR *buffer = (const UCHAR *)irp->AssociatedIrp.SystemBuffer;
    UCHAR expected;
    NTSTATUS status = STATUS_ACCESS_DENIED;
    NDIS_STATUS bridge_status;
#if !defined(KVP_LAB_DATA_CANDIDATE) || !KVP_LAB_DATA_CANDIDATE
    ULONG bridge_length = 0;
    int pause_ready = 0;
#endif
    int has_session;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    /* Fixed FALSE in the real dispatch, never a field from an IOCTL. The
     * compiled producer path below is testable without opening this gate. */
    UNREFERENCED_PARAMETER(pause_ticket);
    if (!data_gate) return STATUS_ACCESS_DENIED;
#endif
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
#if !defined(KVP_LAB_REALDATA_TRIAL) || !KVP_LAB_REALDATA_TRIAL
    KVP_ADAPTER_RX_REF_LAB rx = {0};
#endif
    int session_released = 0;
    *deferred_owner = NULL;
    NdisZeroMemory(deferred_stage, sizeof(*deferred_stage));
#endif
    NdisAcquireSpinLock(&g_control->file_lock);
    has_session = file->has_session;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    has_session = has_session && !file->recovery_in_progress;
#endif
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    has_session = has_session && file->candidate_data_ready;
#endif
    NdisReleaseSpinLock(&g_control->file_lock);
    if (!has_session) return STATUS_ACCESS_DENIED;
    if (!buffer || (code != KVP_IOCTL_TX_PULL_LAB && code != KVP_IOCTL_RX_PUSH_LAB))
        return STATUS_INVALID_PARAMETER;
    if (KvpSessionStateReserve(&file->session, &reservation) != NDIS_STATUS_SUCCESS)
        return STATUS_ACCESS_DENIED;
    /* The reservation retains the PnP object until release. A concurrent
     * revoke/expiry detected by Inspect must deny even this preflight. */
    if (KvpSessionLeaseInspect(&file->session.lease, &snapshot) == NDIS_STATUS_SUCCESS &&
        reservation.instance->has_identity && reservation.instance->luid == snapshot.luid &&
        reservation.instance->generation == snapshot.instance_generation &&
        RtlCompareMemory(reservation.instance->instance_id, snapshot.instance_id, 16) == 16 &&
        RtlCompareMemory(reservation.instance->mac, snapshot.mac, 6) == 6) {
        NdisMoveMemory(binding.instance, snapshot.instance_id, sizeof(binding.instance));
        NdisMoveMemory(binding.organization, snapshot.organization, sizeof(binding.organization));
        binding.generation = snapshot.instance_generation;
        expected = code == KVP_IOCTL_TX_PULL_LAB ? KVP_IPC_TX_PULL : KVP_IPC_RX_PUSH;
        if (!KvpIpcParseLab(buffer, input_length, &binding, &request) ||
            request.operation != expected ||
            (expected == KVP_IPC_RX_PUSH && output_length != 0)
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
            || (expected == KVP_IPC_RX_PUSH &&
                KvpRxValidateAccessFrameLab(request.frame, (ULONG)request.frame_length) != NDIS_STATUS_SUCCESS)
#endif
            )
            status = STATUS_INVALID_PARAMETER;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
        else {
            KVP_SESSION_RESERVATION_LAB published = {0};
            int admitted = 0;
            int published_held = KvpDataCandidateTxAcquire(reservation.instance, &published);
            /* A lease can become ACTIVE before ACTIVATE publishes it. Require
             * the exclusive session actually published for this instance. */
            NdisAcquireSpinLock(&g_control->file_lock);
            if (published_held && published.session == &file->session &&
                published.instance == reservation.instance &&
                file->candidate_rx_active < KVP_RX_MAX_CONCURRENT) {
                ++file->candidate_rx_active;
                admitted = 1;
            }
            NdisReleaseSpinLock(&g_control->file_lock);
            if (admitted && expected == KVP_IPC_RX_PUSH && file->candidate_owner != NULL) {
                KVP_ADAPTER_DATA_VIEW_LAB ready_view = {0};
                /* Stage owns a private nonpaged copy until post-completion
                 * Commit or Discard. The two session/PnP reservations below
                 * end before IoCompleteRequest; no NDIS callback runs here.
                 * Success here acknowledges a local copy, not remote delivery. */
                if (KvpAdapterCandidateResolve(reservation.instance, &ready_view) &&
                    KvpSessionLeaseInspect(&file->session.lease, &snapshot) == NDIS_STATUS_SUCCESS) {
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
                    KVP_TRIAL_EFFECT_LAB *effect=(KVP_TRIAL_EFFECT_LAB *)ExAllocatePool2(
                        POOL_FLAG_NON_PAGED,sizeof(*effect),KVP_TRIAL_EFFECT_TAG);
                    bridge_status=NDIS_STATUS_RESOURCES;
                    if(effect) {
                        NdisZeroMemory(effect,sizeof(*effect)); bridge_status=NDIS_STATUS_NOT_ACCEPTED;
                        if(KvpDataCandidateEffectAcquireTrial(&file->session,reservation.instance,KVP_LINK_EFFECT_RX_TRIAL,effect)) {
                            bridge_status=KvpRxRetirementStageTrial(file->candidate_owner,request.frame,
                                (ULONG)request.frame_length,effect,deferred_stage);
                            if(bridge_status!=NDIS_STATUS_SUCCESS) (VOID)KvpDriverTrialEffectDispose(effect);
                        } else ExFreePoolWithTag(effect,KVP_TRIAL_EFFECT_TAG);
                    }
#else
                    bridge_status = KvpRxRetirementStage(file->candidate_owner,
                        request.frame, (ULONG)request.frame_length, deferred_stage);
#endif
                    if (bridge_status == NDIS_STATUS_SUCCESS) {
                        *deferred_owner = file->candidate_owner;
                        status = STATUS_SUCCESS; /* copied, not delivered */
                    } else if (bridge_status == NDIS_STATUS_INVALID_LENGTH)
                        status = STATUS_INVALID_PARAMETER;
                    else if (bridge_status == NDIS_STATUS_RESOURCES)
                        status = STATUS_INSUFFICIENT_RESOURCES;
                }
            }
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
            else if(admitted && expected==KVP_IPC_TX_PULL) {
                KVP_TRIAL_EFFECT_LAB *effect=(KVP_TRIAL_EFFECT_LAB *)ExAllocatePool2(
                    POOL_FLAG_NON_PAGED,sizeof(*effect),KVP_TRIAL_EFFECT_TAG);
                if(!effect) status=STATUS_INSUFFICIENT_RESOURCES;
                else {
                    NdisZeroMemory(effect,sizeof(*effect));
                    if(KvpDataCandidateEffectAcquireTrial(&file->session,reservation.instance,KVP_LINK_EFFECT_TX_TRIAL,effect)) {
                        *deferred_tx=effect; /* unique storage, retained through IRP completion */
                        if(KvpDataCandidateEffectCurrentTrial(effect)) {
                            ULONG length=0;
                            KVP_QUEUE_POP_RESULT_LAB result=KvpNdisQueueTryPopTrial(effect->resources->tx,
                                (UCHAR *)irp->AssociatedIrp.SystemBuffer,output_length,&length,&effect->tuple,effect->number);
                            if(result==KVP_QUEUE_POP_EMPTY) status=STATUS_SUCCESS;
                            else if(result==KVP_QUEUE_POP_FRAME) {
                                KvpOidRecordTxServiceHandoff(&effect->resources->oid,length);
                                irp->IoStatus.Information=length; status=STATUS_SUCCESS;
                            } else if(result==KVP_QUEUE_POP_SHORT) status=STATUS_BUFFER_TOO_SMALL;
                        }
                    } else ExFreePoolWithTag(effect,KVP_TRIAL_EFFECT_TAG);
                }
            }
#else
            else if (admitted && expected == KVP_IPC_TX_PULL &&
                       KvpAdapterCandidateRxAcquire(&reservation, &rx)) {
                /* A reservation acquired before Pause must not cross a
                 * completed Pause/Restart into the new adapter epoch. */
                if (KvpSessionLeaseInspect(&file->session.lease, &snapshot) == NDIS_STATUS_SUCCESS) {
                    ULONG length = 0;
                    KVP_QUEUE_POP_RESULT_LAB result = KvpNdisQueueTryPop(rx.resources->tx,
                        (UCHAR *)irp->AssociatedIrp.SystemBuffer, output_length, &length);
                    if (result == KVP_QUEUE_POP_EMPTY) status = STATUS_SUCCESS;
                    else if (result == KVP_QUEUE_POP_FRAME) {
                        /* Handoff to service, not remote tunnel delivery. */
                        KvpOidRecordTxServiceHandoff(&rx.resources->oid, length);
                        irp->IoStatus.Information = length;
                        status = STATUS_SUCCESS;
                    } else if (result == KVP_QUEUE_POP_SHORT) status = STATUS_BUFFER_TOO_SMALL;
                }
                /* The queue operation or indication has returned. Keep the
                 * adapter count until the session reference is released. */
                KvpSessionStateRelease(&reservation);
                session_released = 1;
                if (KvpAdapterCandidateRxFinish(&rx, pause_ticket) != NDIS_STATUS_SUCCESS)
                    status = STATUS_INTERNAL_ERROR;
            }
#endif
            if (admitted) {
                NdisAcquireSpinLock(&g_control->file_lock);
                --file->candidate_rx_active;
                NdisReleaseSpinLock(&g_control->file_lock);
            }
            if (published_held) KvpDataCandidateTxRelease(&published);
        }
#else
        else {
            /* The same reservation stays held until the bridge returns. Its
             * resolver ALWAYS returns NULL, so the bridge cannot reach a gate,
             * queue or NDIS lifecycle. The only expected result is refusal. */
            bridge_status = KvpDataBridgeRequestLab(&file->binding, KvpControlResolveClosedLab,
                expected, buffer, input_length, (UCHAR *)irp->AssociatedIrp.SystemBuffer,
                output_length, &bridge_length, &pause_ready);
            if (bridge_status != NDIS_STATUS_NOT_ACCEPTED || bridge_length != 0 || pause_ready != 0)
                status = STATUS_INTERNAL_ERROR;
        }
#endif
    }
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    if (!session_released)
#endif
        KvpSessionStateRelease(&reservation);
    return status;
}
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
static BOOLEAN KvpControlCandidatePurgeComplete(KVP_CONTROL_FILE_LAB *file)
{
    int complete;
    NdisAcquireSpinLock(&g_control->file_lock);
    complete = file->candidate_purged;
    NdisReleaseSpinLock(&g_control->file_lock);
    return (BOOLEAN)(complete != 0);
}
/* Caller drained all session reservations and keeps the exclusive claim.
 * A missing instance is safe only after Halt closed the queue and withdrew
 * this exact generation. Never infer it from an unrelated claim mismatch. */
static BOOLEAN KvpControlCandidatePurge(KVP_CONTROL_FILE_LAB *file,
    KVP_INSTANCE_ENTRY_LAB *entry, int retired)
{
    if (KvpControlCandidatePurgeComplete(file)) return TRUE;
    if (entry != NULL) {
        if (KvpAdapterCandidatePurge(entry) != NDIS_STATUS_SUCCESS) return FALSE;
    } else if (!retired) return FALSE;
    NdisAcquireSpinLock(&g_control->file_lock);
    file->candidate_purged = 1;
    NdisReleaseSpinLock(&g_control->file_lock);
    return TRUE;
}
/* After the session's producers have drained and both queues have been
 * purged, seal the independent claim owner. No wait is allowed here: a later
 * worker may still hold it. The current candidate resolver denies all data,
 * so DONE is immediate in the only executable path. */
static BOOLEAN KvpControlCandidateSealOwner(KVP_CONTROL_FILE_LAB *file)
{
    KVP_RX_RETIREMENT_LAB *owner = file->candidate_owner;
    int phase;
    if (!owner) return TRUE;
    phase = KvpRxRetirementPhase(owner);
    if (phase == KVP_RX_RETIRE_PREPARED)
        (VOID)KvpRxRetirementAbortPreparedTransferred(owner, file->binding.registry,
            file->binding.luid, file->binding.generation);
    else KvpRxRetirementSeal(owner);
    phase = KvpRxRetirementPhase(owner);
    return (BOOLEAN)(phase == KVP_RX_RETIRE_SEALED ||
        phase == KVP_RX_RETIRE_FINALIZING || phase == KVP_RX_RETIRE_DONE);
}
static BOOLEAN KvpControlCandidateClaimReleased(KVP_CONTROL_FILE_LAB *file)
{
    if (file->candidate_owner)
        return KvpControlCandidateSealOwner(file); /* claim retained by owner until DONE */
    return (BOOLEAN)(KvpFileBindingReleaseClaim(&file->binding) == NDIS_STATUS_SUCCESS);
}
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
static BOOLEAN KvpControlTrialLinkRevocationDrained(KVP_CONTROL_FILE_LAB *file)
{
    KVP_INSTANCE_REGISTRY_LAB *registry;
    KVP_INSTANCE_ENTRY_LAB *entry;
    ULONG64 luid, generation;
    BOOLEAN drained = FALSE;
    NdisAcquireSpinLock(&file->binding.lock);
    registry = file->binding.registry;
    luid = file->binding.luid; generation = file->binding.generation;
    NdisReleaseSpinLock(&file->binding.lock);
    if (!registry || !luid || !generation) return FALSE;
    entry = KvpInstanceAcquire(registry, luid, generation);
    if (entry) {
        drained = KvpDriverTrialLinkRevocationDrained(entry);
        KvpInstanceRelease(entry);
    }
    /* Only Halt's explicit post-rundown/resource receipt can replace the
     * live link check. Absence alone, Pause or a new generation cannot. */
    else drained = KvpInstanceHaltDrained(registry,luid,generation);
    return drained;
}
/* Called only by CLOSE after dispatch rundown and complete session/queue/RX
 * drainage. The link snapshot is checked again under the registry lock. This
 * depends on TrialAdmit remaining hard-denied: future admission must use the
 * same registry lock, otherwise this snapshot cannot authorize fence release.
 * A failed check intentionally quarantines this instance until withdrawal. */
static VOID KvpControlTrialReleaseRevocationFence(KVP_CONTROL_FILE_LAB *file)
{
    KVP_INSTANCE_REGISTRY_LAB *registry = file->binding.registry;
    KVP_INSTANCE_ENTRY_LAB *entry;
    ULONG64 luid = file->binding.luid, generation = file->binding.generation;
    ULONG64 claim_generation = file->binding.candidate_claim_generation;
    if (!registry || !luid || !generation) return;
    entry = KvpInstanceAcquire(registry, luid, generation);
    if (!entry) return;
    NdisAcquireSpinLock(&registry->lock);
    if (entry->published && entry->trial_revocation_session == &file->session &&
        entry->trial_revocation_claim_generation == claim_generation &&
        KvpDriverTrialLinkRevocationDrained(entry)) {
        entry->trial_revocation_session = NULL;
        entry->trial_revocation_claim_generation = 0;
    }
    NdisReleaseSpinLock(&registry->lock);
    KvpInstanceRelease(entry);
}
#endif
static BOOLEAN KvpControlCandidateRevocationComplete(KVP_CONTROL_FILE_LAB *file)
{
    int purged, drained;
    KVP_RX_RETIREMENT_LAB *owner;
    NdisAcquireSpinLock(&g_control->file_lock);
    purged = file->candidate_purged;
    owner = file->candidate_owner;
    NdisReleaseSpinLock(&g_control->file_lock);
    NdisAcquireSpinLock(&file->session.lock);
    drained = file->session.drained;
    NdisReleaseSpinLock(&file->session.lock);
    if (!purged || !drained || (owner && KvpRxRetirementPhase(owner) != KVP_RX_RETIRE_DONE))
        return FALSE;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    return KvpControlTrialLinkRevocationDrained(file);
#else
    return TRUE;
#endif
}
static VOID KvpControlOwnerFinalizer(KVP_RX_RETIREMENT_LAB *owner, PVOID context)
{
    UNREFERENCED_PARAMETER(context);
    /* No wait or adapter access: the last owner reference claimed this call. */
    KvpRxRetirementDestroy(owner);
    ExFreePoolWithTag(owner, KVP_CONTROL_OWNER_TAG);
}
static VOID KvpControlCandidateDestroyOwner(KVP_CONTROL_FILE_LAB *file)
{
    KVP_RX_RETIREMENT_LAB *owner = file->candidate_owner;
    if (!owner) return;
    /* CLOSE drops its last pointer; a live worker owns later finalization. */
    (VOID)KvpRxRetirementDetachFile(owner);
    file->candidate_owner = NULL;
}
static NDIS_STATUS KvpControlCandidateActivate(KVP_CONTROL_FILE_LAB *file,
    const UCHAR *buffer, ULONG64 *deadline)
{
    KVP_RX_RETIREMENT_LAB *owner;
    ULONG64 luid, generation, claim_generation = 0;
    NDIS_STATUS status;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return NDIS_STATUS_INVALID_DATA;
    owner = (KVP_RX_RETIREMENT_LAB *)ExAllocatePool2(POOL_FLAG_NON_PAGED,
        sizeof(*owner), KVP_CONTROL_OWNER_TAG);
    if (!owner) return NDIS_STATUS_RESOURCES;
    status = KvpRxRetirementPrepareActive(owner);
    if (status != NDIS_STATUS_SUCCESS) {
        ExFreePoolWithTag(owner, KVP_CONTROL_OWNER_TAG);
        return status;
    }
    if (KvpRxRetirementSetFinalizer(owner, KvpControlOwnerFinalizer, NULL) != NDIS_STATUS_SUCCESS) {
        (VOID)KvpRxRetirementDestroyPrepared(owner);
        ExFreePoolWithTag(owner, KVP_CONTROL_OWNER_TAG);
        return NDIS_STATUS_NOT_ACCEPTED;
    }
    NdisAcquireSpinLock(&file->binding.lock);
    luid = file->binding.luid; generation = file->binding.generation;
    NdisReleaseSpinLock(&file->binding.lock);
    status = KvpSessionStateActivate(&file->session, buffer + 24, buffer + 40,
        KvpControlRead64(buffer + 8), KvpControlRead64(buffer + 16),
        buffer + 48, buffer + 64, KvpControlRead64(buffer + 80), deadline);
    if (status == NDIS_STATUS_SUCCESS)
        status = KvpFileBindingTransferActiveCandidate(&file->binding, &file->session,
            owner, &claim_generation);
    if (status != NDIS_STATUS_SUCCESS) {
        (VOID)KvpSessionStateRevoke(&file->session);
        (VOID)KvpRxRetirementDestroyPrepared(owner);
        ExFreePoolWithTag(owner, KVP_CONTROL_OWNER_TAG);
        return status;
    }
    /* The binding operation held by this IOCTL keeps CLEANUP out until the
     * independent owner is visible. Adopt cannot allocate or fail for the
     * freshly prepared private owner and the validated transfer result. */
    status = KvpRxRetirementAdoptTransferred(owner, file->binding.registry,
        luid, generation, claim_generation);
    NdisAcquireSpinLock(&g_control->file_lock);
    file->candidate_owner = owner;
    NdisReleaseSpinLock(&g_control->file_lock);
    if (status == NDIS_STATUS_SUCCESS)
        status = KvpDataCandidatePublish(&file->session);
    if (status != NDIS_STATUS_SUCCESS) (VOID)KvpSessionStateRevoke(&file->session);
    return status;
}
#endif
/* Session commands are broker assertions, not cryptographic server proofs.
 * All data remains denied. Fixed lengths keep METHOD_BUFFERED parsing bounded. */
static NTSTATUS KvpControlSessionRequestInner(KVP_CONTROL_FILE_LAB *file, PIRP irp,
    ULONG code, ULONG in_size, ULONG out_size)
{
    UCHAR *buffer = (UCHAR *)irp->AssociatedIrp.SystemBuffer;
    ULONG64 deadline = 0;
    NDIS_STATUS status;
    int has_session, revoke_state;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    KVP_INSTANCE_ENTRY_LAB *drain_entry = NULL;
    int retired = 0;
    NDIS_STATUS capture_status;
#endif
    NdisAcquireSpinLock(&g_control->file_lock);
    has_session = file->has_session;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    has_session = has_session && !file->recovery_in_progress;
#endif
    NdisReleaseSpinLock(&g_control->file_lock);
    if (!has_session) return STATUS_ACCESS_DENIED;
    if (!buffer) return STATUS_INVALID_PARAMETER;
    if (code == KVP_IOCTL_SESSION_ACTIVATE_LAB) {
        if (in_size != 88 || out_size < 16 || !KvpControlHeader(buffer,"KVA1",1) ||
            buffer[46] || buffer[47]) return STATUS_INVALID_PARAMETER;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
        status = KvpControlCandidateActivate(file, buffer, &deadline);
#else
        status = KvpSessionStateActivate(&file->session, buffer + 24, buffer + 40,
            KvpControlRead64(buffer + 8), KvpControlRead64(buffer + 16),
            buffer + 48, buffer + 64, KvpControlRead64(buffer + 80), &deadline);
#endif
    } else if (code == KVP_IOCTL_SESSION_RENEW_LAB) {
        if (in_size != 40 || out_size < 16 || !KvpControlHeader(buffer,"KVR1",1))
            return STATUS_INVALID_PARAMETER;
        status = KvpSessionStateRenew(&file->session,buffer + 8,KvpControlRead64(buffer + 24),
            KvpControlRead64(buffer + 32), &deadline);
    } else {
        if (in_size != 24 || out_size != 0 || !KvpControlHeader(buffer,"KVX1",1))
            return STATUS_INVALID_PARAMETER;
        NdisAcquireSpinLock(&g_control->file_lock);
        revoke_state = file->revoke_completed ? 1 : (file->revoke_in_progress ? 2 : 0);
        if (revoke_state && RtlCompareMemory(file->revoke_nonce,buffer + 8,16) != 16) revoke_state = 3;
        NdisReleaseSpinLock(&g_control->file_lock);
        if (revoke_state == 1) return STATUS_SUCCESS;
        if (revoke_state == 2) {
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
            if (KvpControlCandidateRevocationComplete(file)) {
                NdisAcquireSpinLock(&g_control->file_lock);
                file->revoke_in_progress = 0; file->revoke_completed = 1;
                NdisReleaseSpinLock(&g_control->file_lock);
                return STATUS_SUCCESS;
            }
#endif
            return STATUS_DEVICE_BUSY;
        }
        if (revoke_state == 3) return STATUS_ACCESS_DENIED;
        if (!KvpSessionLeaseMatchesRevocation(&file->session.lease,buffer + 8))
            return STATUS_ACCESS_DENIED;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        NdisAcquireSpinLock(&file->admission_lock);
#endif
        NdisAcquireSpinLock(&g_control->file_lock);
        revoke_state = file->revoke_completed ? 1 : (file->revoke_in_progress ? 2 : 0);
        if (revoke_state && RtlCompareMemory(file->revoke_nonce,buffer + 8,16) != 16) revoke_state = 3;
        if (!revoke_state) {
            NdisMoveMemory(file->revoke_nonce,buffer + 8,16);
            file->revoke_in_progress = 1;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
            file->candidate_data_ready = 0;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
            file->recovery_ready = 0;
            KvpControlPumpClearLocked(file);
            file->pump_terminal=1;
#endif
#endif
        }
        NdisReleaseSpinLock(&g_control->file_lock);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        NdisReleaseSpinLock(&file->admission_lock);
#endif
        if (revoke_state == 1) return STATUS_SUCCESS;
        if (revoke_state == 2) return STATUS_DEVICE_BUSY;
        if (revoke_state == 3) return STATUS_ACCESS_DENIED;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
        /* This reference is independent of binding.operations: the current
         * IOCTL itself owns a binding operation and must not wait on it. */
        capture_status = KvpFileBindingCaptureCandidate(&file->binding, &drain_entry, &retired);
        status = KvpSessionStateRevoke(&file->session);
        if (status != NDIS_STATUS_SUCCESS || capture_status != NDIS_STATUS_SUCCESS ||
            KvpSessionStateDrainControlOnly(&file->session) != NDIS_STATUS_SUCCESS ||
            !KvpControlCandidatePurge(file, drain_entry, retired) ||
            !KvpControlCandidateSealOwner(file)) {
            if (drain_entry) KvpInstanceRelease(drain_entry);
            return STATUS_DEVICE_BUSY;
        }
        if (drain_entry) KvpInstanceRelease(drain_entry);
        if (file->candidate_owner &&
            KvpRxRetirementPhase(file->candidate_owner) != KVP_RX_RETIRE_DONE)
            return STATUS_DEVICE_BUSY;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        if (!KvpControlTrialLinkRevocationDrained(file)) return STATUS_DEVICE_BUSY;
#endif
#else
        if (KvpSessionStateRevoke(&file->session) != NDIS_STATUS_SUCCESS ||
            KvpSessionStateDrainControlOnly(&file->session) != NDIS_STATUS_SUCCESS)
            return STATUS_ACCESS_DENIED;
#endif
        NdisAcquireSpinLock(&g_control->file_lock);
        file->revoke_in_progress = 0; file->revoke_completed = 1;
        NdisReleaseSpinLock(&g_control->file_lock);
        return STATUS_SUCCESS;
    }
    if (status != NDIS_STATUS_SUCCESS) return STATUS_ACCESS_DENIED;
    buffer[0] = 'K'; buffer[1] = 'V'; buffer[2] = 'R'; buffer[3] = '0';
    buffer[4] = 1; buffer[5] = buffer[6] = buffer[7] = 0;
    KvpControlWrite64(buffer + 8,deadline);
    irp->IoStatus.Information = 16;
    return STATUS_SUCCESS;
}
static NTSTATUS KvpControlSessionRequest(KVP_CONTROL_FILE_LAB *file, PIRP irp,
    ULONG code, ULONG in_size, ULONG out_size)
{
    NTSTATUS status;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    int admitted;
    NdisAcquireSpinLock(&g_control->file_lock);
    admitted = !file->candidate_command_busy;
    if (admitted) {
        file->candidate_command_busy = 1;
    }
    NdisReleaseSpinLock(&g_control->file_lock);
    if (!admitted) return STATUS_DEVICE_BUSY;
#endif
    status = KvpControlSessionRequestInner(file, irp, code, in_size, out_size);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    NdisAcquireSpinLock(&g_control->file_lock);
    if (code == KVP_IOCTL_SESSION_ACTIVATE_LAB && status == STATUS_SUCCESS)
        file->candidate_data_ready = 1;
    file->candidate_command_busy = 0;
    NdisReleaseSpinLock(&g_control->file_lock);
#endif
    return status;
}
/* Caller has drained the file's admitted operations. A failed or competing
 * drain is not proof of completion. In that abnormal case retain the storage
 * rather than destroying live state. This is control-only: no queue is used. */
static BOOLEAN KvpControlCloseSession(KVP_CONTROL_FILE_LAB *file, BOOLEAN destroy
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    , KVP_INSTANCE_ENTRY_LAB *drain_entry, int retired
#endif
    )
{
    int drained;
    int has_session;
    NdisAcquireSpinLock(&g_control->file_lock);
    has_session = file->has_session;
    NdisReleaseSpinLock(&g_control->file_lock);
    if (!has_session) {
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
        /* No session means no candidate data producer could exist. */
        NdisAcquireSpinLock(&g_control->file_lock); file->candidate_purged = 1;
        NdisReleaseSpinLock(&g_control->file_lock);
#endif
        return TRUE;
    }
    (VOID)KvpSessionStateRevoke(&file->session);
    (VOID)KvpSessionStateDrainControlOnly(&file->session);
    NdisAcquireSpinLock(&file->session.lock);
    drained = file->session.drained;
    NdisReleaseSpinLock(&file->session.lock);
    if (!drained) return FALSE;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    if (!KvpControlCandidatePurge(file, drain_entry, retired) ||
        !KvpControlCandidateSealOwner(file)) return FALSE;
#endif
    if (destroy) {
        KvpSessionStateDestroy(&file->session);
        NdisAcquireSpinLock(&g_control->file_lock);
        file->has_session = 0;
        NdisReleaseSpinLock(&g_control->file_lock);
    }
    return TRUE;
}
#if defined(KVP_DATA_V2) && KVP_DATA_V2
#include "kvp_control_data_v2_lab.inc"
#endif
_Use_decl_annotations_
static NTSTATUS KvpControlDispatch(PDEVICE_OBJECT device, PIRP irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    KVP_CONTROL_DEVICE_LAB *control = g_control;
    BOOLEAN admitted = ExAcquireRundownProtection(&control->dispatches);
    KVP_CONTROL_FILE_LAB *file = NULL;
    BOOLEAN operation = FALSE;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    KVP_ADAPTER_PAUSE_TICKET_LAB pause_ticket = {0};
    KVP_RX_RETIREMENT_LAB *deferred_owner = NULL;
    KVP_RX_RETIREMENT_TICKET deferred_stage = {0};
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    KVP_TRIAL_EFFECT_LAB *deferred_tx=NULL;
#if defined(KVP_DATA_V2) && KVP_DATA_V2
    KVP_RX_BATCH_JOB_LAB *deferred_v2job=NULL;
#endif
#endif
#endif
    NTSTATUS status = STATUS_DELETE_PENDING;
    UNREFERENCED_PARAMETER(device);
    irp->IoStatus.Information = 0;
    /* FsContext publication, acquisition and detachment share one lock.
     * CLOSE detaches before waiting, so no later lookup can see freed memory. */
    if (stack->FileObject != NULL && stack->MajorFunction != IRP_MJ_CREATE) {
        NdisAcquireSpinLock(&control->file_lock);
        file = (KVP_CONTROL_FILE_LAB *)stack->FileObject->FsContext;
        if (file != NULL) {
            if (stack->MajorFunction == IRP_MJ_CLOSE) stack->FileObject->FsContext = NULL;
            else if (!ExAcquireRundownProtection(&file->dispatches)) file = NULL;
        }
        NdisReleaseSpinLock(&control->file_lock);
    }
    if (admitted) {
        status = STATUS_ACCESS_DENIED;
        if (stack->MajorFunction == IRP_MJ_CREATE) {
            /* A successful CREATE grants only control queries and local binding.
             * Recheck the issuing thread on every IOCTL: a duplicated handle
             * must not inherit service authority. Binding grants no data access. */
            if (stack->FileObject != NULL &&
                stack->FileObject->FileName.Length == 0 &&
                KvpServiceIrpAllowedLab(irp)) {
                KVP_CONTROL_FILE_LAB *created = (KVP_CONTROL_FILE_LAB *)
                    ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*created), KVP_CONTROL_FILE_TAG);
                if (created == NULL) status = STATUS_INSUFFICIENT_RESOURCES;
                else {
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
                    NdisAllocateSpinLock(&created->admission_lock);
                    created->recovery_ready = 0; /* explicit even if pool is zero-initialized */
                    created->pumps_ready = 0;
                    created->recovery_closing = 0;
                    created->recovery_in_progress = 0;
                    created->pump_terminal = 0;
#endif
                    ExInitializeRundownProtection(&created->dispatches);
                    KvpFileBindingInitialize(&created->binding, control->registry);
                    NdisAcquireSpinLock(&control->file_lock);
                    if (stack->FileObject->FsContext == NULL) {
                        stack->FileObject->FsContext = created;
                        created = NULL;
                        status = STATUS_SUCCESS;
                    }
                    NdisReleaseSpinLock(&control->file_lock);
                    if (created != NULL) {
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
                        NdisFreeSpinLock(&created->admission_lock);
#endif
                        (VOID)KvpFileBindingClose(&created->binding);
                        KvpFileBindingDestroy(&created->binding);
                        ExFreePoolWithTag(created, KVP_CONTROL_FILE_TAG);
                    }
                }
            }
        } else if (stack->MajorFunction == IRP_MJ_DEVICE_CONTROL) {
            ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
#if !defined(KVP_LAB_REALDATA_TRIAL) || !KVP_LAB_REALDATA_TRIAL
            if (code == KVP_IOCTL_RECOVER_BIND_TRIAL_LAB) status = STATUS_INVALID_DEVICE_REQUEST;
            else
#endif
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
            if (code == KVP_IOCTL_READINESS_V1_TRIAL_LAB || code == KVP_IOCTL_READINESS_QUERY_V1_TRIAL_LAB ||
                code == KVP_IOCTL_PUMP_RESERVE_TRIAL_LAB || code == KVP_IOCTL_PUMP_CANCEL_TRIAL_LAB ||
                code == KVP_IOCTL_PUMP_PRESENCE_TRIAL_LAB) {
                if (file != NULL && (operation = KvpFileBindingBeginControl(&file->binding)) &&
                    KvpServiceIrpAllowedLab(irp)) {
                    if (code == KVP_IOCTL_PUMP_RESERVE_TRIAL_LAB || code == KVP_IOCTL_PUMP_CANCEL_TRIAL_LAB ||
                        code == KVP_IOCTL_PUMP_PRESENCE_TRIAL_LAB)
                        status = KvpControlPumpReservationTrial(file,irp,code,
                            stack->Parameters.DeviceIoControl.InputBufferLength,
                            stack->Parameters.DeviceIoControl.OutputBufferLength);
                    else if (code == KVP_IOCTL_READINESS_QUERY_V1_TRIAL_LAB)
                        status = KvpControlReadinessQueryTrial(file, irp,
                            stack->Parameters.DeviceIoControl.InputBufferLength,
                            stack->Parameters.DeviceIoControl.OutputBufferLength);
                    else status = KvpControlReadinessTrial(file, irp,
                        stack->Parameters.DeviceIoControl.InputBufferLength,
                        stack->Parameters.DeviceIoControl.OutputBufferLength);
                }
            } else
#endif
#if defined(KVP_DATA_V2) && KVP_DATA_V2
            if (code == KVP_IOCTL_DATA_V2_CAPS || code == KVP_IOCTL_DATA_V2_TX ||
                code == KVP_IOCTL_DATA_V2_RX || code == KVP_IOCTL_DATA_V2_NOTIFY || code == KVP_IOCTL_DATA_V2_STATS) {
                if (file != NULL && (operation = KvpFileBindingBeginControl(&file->binding)) && KvpServiceIrpAllowedLab(irp))
                    status=KvpControlDataV2(file,irp,code,stack->Parameters.DeviceIoControl.InputBufferLength,
                        stack->Parameters.DeviceIoControl.OutputBufferLength,&deferred_tx,&deferred_v2job);
            } else
#endif
            if (code != KVP_IOCTL_CAPS_LAB && code != KVP_IOCTL_INSTANCE_QUERY_LAB && code != KVP_IOCTL_INSTANCE_IDENTITY_LAB &&
                code != KVP_IOCTL_RECOVER_BIND_TRIAL_LAB &&
                code != KVP_IOCTL_SESSION_ACTIVATE_LAB && code != KVP_IOCTL_SESSION_RENEW_LAB && code != KVP_IOCTL_SESSION_REVOKE_LAB &&
                code != KVP_IOCTL_BIND_LAB && code != KVP_IOCTL_TX_PULL_LAB &&
                code != KVP_IOCTL_RX_PUSH_LAB) status = STATUS_INVALID_DEVICE_REQUEST;
            else if ((code == KVP_IOCTL_CAPS_LAB || code == KVP_IOCTL_INSTANCE_QUERY_LAB || code == KVP_IOCTL_INSTANCE_IDENTITY_LAB ||
                      code == KVP_IOCTL_RECOVER_BIND_TRIAL_LAB ||
                      code == KVP_IOCTL_SESSION_ACTIVATE_LAB || code == KVP_IOCTL_SESSION_RENEW_LAB || code == KVP_IOCTL_SESSION_REVOKE_LAB ||
                      code == KVP_IOCTL_BIND_LAB || code == KVP_IOCTL_TX_PULL_LAB || code == KVP_IOCTL_RX_PUSH_LAB) && file != NULL &&
                     (operation = KvpFileBindingBeginControl(&file->binding)) && KvpServiceIrpAllowedLab(irp)) {
                ULONG in_size = stack->Parameters.DeviceIoControl.InputBufferLength;
                ULONG out_size = stack->Parameters.DeviceIoControl.OutputBufferLength;
                if (code == KVP_IOCTL_TX_PULL_LAB || code == KVP_IOCTL_RX_PUSH_LAB) {
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
                    /* A snapshot admits only entry into the preflight. The
                     * typed owner effect rechecks the exact committed tuple
                     * before any queue pop or RX stage. */
#if defined(KVP_DATA_V2) && KVP_DATA_V2
                    { ULONG64 v2_start=KvpV2Time();
#endif
                    status = KvpControlDataPreflight(file,irp,code,in_size,out_size,
                        &pause_ticket,&deferred_owner,&deferred_stage,&deferred_tx,
                        KvpControlDataArmedTrial(file));
#if defined(KVP_DATA_V2) && KVP_DATA_V2
                      KvpControlV2Record(file,code,status,irp->IoStatus.Information,in_size,v2_start); }
#endif
#else
                    status = KvpControlDataPreflight(file, irp, code, in_size, out_size
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
                        , &pause_ticket, &deferred_owner, &deferred_stage
#endif
                        );
#endif
                } else if (code == KVP_IOCTL_SESSION_ACTIVATE_LAB || code == KVP_IOCTL_SESSION_RENEW_LAB ||
                    code == KVP_IOCTL_SESSION_REVOKE_LAB)
                    status = KvpControlSessionRequest(file,irp,code,in_size,out_size);
                else if (code != KVP_IOCTL_CAPS_LAB)
                    status = KvpControlInstanceRequest(file, irp, code, in_size, out_size);
                else if (irp->AssociatedIrp.SystemBuffer != NULL &&
                    KvpCapsLab((const KvpIpcByte *)irp->AssociatedIrp.SystemBuffer, in_size,
                               (KvpIpcByte *)irp->AssociatedIrp.SystemBuffer, out_size)) {
                    status = STATUS_SUCCESS;
                    irp->IoStatus.Information = KVP_CAPS_RESPONSE_SIZE;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
                    ((UCHAR *)irp->AssociatedIrp.SystemBuffer)[8] = 1; /* KVL0 v1 */
#endif
                } else status = STATUS_INVALID_PARAMETER;
            }
        }
    }
    if (stack->MajorFunction == IRP_MJ_CLEANUP) {
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
        if (file != NULL) {
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
            NdisAcquireSpinLock(&file->admission_lock);
#endif
            NdisAcquireSpinLock(&g_control->file_lock);
            file->candidate_data_ready = 0;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
            file->recovery_ready = 0;
            KvpControlPumpClearLocked(file);
            file->pump_terminal=1;
            file->recovery_closing = 1;
#endif
            NdisReleaseSpinLock(&g_control->file_lock);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
            NdisReleaseSpinLock(&file->admission_lock);
#endif
            KVP_INSTANCE_ENTRY_LAB *drain_entry = NULL;
            int retired = 0;
            BOOLEAN drained = FALSE;
            NDIS_STATUS capture = KvpFileBindingStopCandidate(&file->binding, &drain_entry, &retired);
            /* KVX1 may already have purged and retired the independent claim
             * while the handle remained open; it cannot be captured again. */
            if (capture == NDIS_STATUS_NOT_ACCEPTED && file->candidate_owner != NULL &&
                KvpControlCandidatePurgeComplete(file) &&
                KvpRxRetirementPhase(file->candidate_owner) == KVP_RX_RETIRE_DONE) {
                capture = NDIS_STATUS_SUCCESS; retired = 1;
            }
            if (capture == NDIS_STATUS_SUCCESS)
                drained = KvpControlCloseSession(file, FALSE, drain_entry, retired);
            if (drain_entry) KvpInstanceRelease(drain_entry);
            if (drained) (VOID)KvpControlCandidateClaimReleased(file);
        }
#else
        if (file != NULL && KvpFileBindingStop(&file->binding) == NDIS_STATUS_SUCCESS &&
            KvpControlCloseSession(file,FALSE))
            (VOID)KvpFileBindingReleaseClaim(&file->binding);
#endif
        status = STATUS_SUCCESS;
    } else if (stack->MajorFunction == IRP_MJ_CLOSE) {
        if (file != NULL) {
            ExWaitForRundownProtectionRelease(&file->dispatches);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
            {
                KVP_INSTANCE_ENTRY_LAB *drain_entry = NULL;
                int retired = 0;
                BOOLEAN drained = FALSE;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
                BOOLEAN trial_releasable = FALSE;
#endif
                NDIS_STATUS capture = KvpFileBindingStopCandidate(&file->binding, &drain_entry, &retired);
                if (capture == NDIS_STATUS_NOT_ACCEPTED) {
                    if (KvpControlCandidatePurgeComplete(file)) capture = NDIS_STATUS_SUCCESS;
                    else capture = KvpFileBindingCaptureCandidate(&file->binding, &drain_entry, &retired);
                }
                if (capture == NDIS_STATUS_SUCCESS)
                    drained = KvpControlCloseSession(file, FALSE, drain_entry, retired);
                if (drain_entry) KvpInstanceRelease(drain_entry);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
                if (drained && file->has_session)
                    trial_releasable = KvpControlCandidateRevocationComplete(file);
#endif
                if (drained && KvpControlCandidateClaimReleased(file) &&
                    KvpControlCloseSession(file, TRUE, NULL, 0)) {
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
                    if (trial_releasable) KvpControlTrialReleaseRevocationFence(file);
                    NdisFreeSpinLock(&file->admission_lock);
#endif
                    KvpControlCandidateDestroyOwner(file);
                    KvpFileBindingDestroy(&file->binding);
                    ExFreePoolWithTag(file, KVP_CONTROL_FILE_TAG);
                }
            }
#else
            (VOID)KvpFileBindingStop(&file->binding);
            if (KvpControlCloseSession(file,FALSE) &&
                KvpFileBindingReleaseClaim(&file->binding) == NDIS_STATUS_SUCCESS &&
                KvpControlCloseSession(file,TRUE)) {
                KvpFileBindingDestroy(&file->binding);
                ExFreePoolWithTag(file, KVP_CONTROL_FILE_TAG);
            }
#endif
            file = NULL;
        }
        status = STATUS_SUCCESS;
    }
    irp->IoStatus.Status = status;
    if (status != STATUS_SUCCESS || stack->MajorFunction != IRP_MJ_DEVICE_CONTROL)
        irp->IoStatus.Information = 0;
    /* Completion may re-enter CLOSE synchronously; do not retain a file lock
     * or rundown reference over IoCompleteRequest. No file/IRP buffer access
     * follows these releases. These synchronous handlers never pend an IRP. */
    if (operation) KvpFileBindingEndControl(&file->binding);
    if (file != NULL) ExReleaseRundownProtection(&file->dispatches);
    IoCompleteRequest(irp, IO_NO_INCREMENT);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    if(deferred_tx) (VOID)KvpDriverTrialEffectDispose(deferred_tx);
#if defined(KVP_DATA_V2) && KVP_DATA_V2
    if(deferred_v2job) KvpRxBatchSubmit(deferred_v2job);
#endif
#endif
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    if (deferred_owner != NULL) {
        KVP_RX_RETIREMENT_WORKER_TICKET worker = {0};
        /* The Stage is the only owner reference across completion. CLEANUP,
         * CLOSE, Pause or expiry may have sealed it meanwhile. Both paths
         * consume that reference; neither permits owner/IRP/file access
         * afterward. A successful IOCTL reported a copy, not delivery. */
        if (KvpRxRetirementWorkerAcquire(deferred_owner, &worker) == NDIS_STATUS_SUCCESS)
            (VOID)KvpRxWorkerSubmit(deferred_owner, &deferred_stage, &worker);
        else (VOID)KvpRxRetirementDiscard(deferred_owner, &deferred_stage);
    }
    /* Ticket contains no IRP, file or adapter pointer owned by this dispatch. */
    KvpAdapterCandidatePauseComplete(&pause_ticket);
#endif
    /* Last access to control; the code after release still has to return. */
    if (admitted) ExReleaseRundownProtection(&control->dispatches);
    return status;
}
NDIS_STATUS KvpControlRegisterLab(NDIS_HANDLE driver, KVP_CONTROL_DEVICE_LAB *control)
{
    return KvpControlRegisterWithRegistryLab(driver, control, NULL);
}
NDIS_STATUS KvpControlRegisterWithRegistryLab(NDIS_HANDLE driver,
    KVP_CONTROL_DEVICE_LAB *control, KVP_INSTANCE_REGISTRY_LAB *registry)
{
    NDIS_DEVICE_OBJECT_ATTRIBUTES attributes;
/* Le peripherique de controle suit l identite du paquet. Une variante de
 * production ne doit ni exposer un nom de laboratoire, ni entrer en collision
 * avec un pilote LAB_ONLY installe sur la meme machine : les deux
 * enregistrements porteraient le meme nom et le second echouerait. */
#if defined(KVP_PRODUCTION_ADAPTER) && KVP_PRODUCTION_ADAPTER
    NDIS_STRING device_name = RTL_CONSTANT_STRING(L"\\Device\\KermariaVpnControl");
    NDIS_STRING symbolic_name = RTL_CONSTANT_STRING(L"\\DosDevices\\KermariaVpnControl");
#else
    NDIS_STRING device_name = RTL_CONSTANT_STRING(L"\\Device\\KermariaVpnLabControl");
    NDIS_STRING symbolic_name = RTL_CONSTANT_STRING(L"\\DosDevices\\KermariaVpnLabControl");
#endif
    UNICODE_STRING sddl = RTL_CONSTANT_STRING(L"D:P(A;;GA;;;SY)");
    PDEVICE_OBJECT object = NULL;
    NDIS_HANDLE registration = NULL;
    NDIS_STATUS status;
    if (driver == NULL || control == NULL || g_control != NULL)
        return NDIS_STATUS_INVALID_DATA;
    ExInitializeRundownProtection(&control->dispatches);
    NdisAllocateSpinLock(&control->file_lock);
    control->registry = registry;
    g_control = control;
    NdisZeroMemory(g_dispatch, sizeof(g_dispatch));
    g_dispatch[IRP_MJ_CREATE] = KvpControlDispatch;
    g_dispatch[IRP_MJ_CLOSE] = KvpControlDispatch;
    g_dispatch[IRP_MJ_CLEANUP] = KvpControlDispatch;
    g_dispatch[IRP_MJ_DEVICE_CONTROL] = KvpControlDispatch;
    NdisZeroMemory(&attributes, sizeof(attributes));
    attributes.Header.Type = NDIS_OBJECT_TYPE_DEVICE_OBJECT_ATTRIBUTES;
    attributes.Header.Revision = NDIS_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    attributes.Header.Size = NDIS_SIZEOF_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    attributes.DeviceName = &device_name;
    attributes.SymbolicName = &symbolic_name;
    attributes.MajorFunctions = g_dispatch;
    attributes.DefaultSDDLString = &sddl;
    status = NdisRegisterDeviceEx(driver, &attributes, &object, &registration);
    if (status == NDIS_STATUS_SUCCESS) control->registration = registration;
    else NdisFreeSpinLock(&control->file_lock); /* No dispatch was published. */
    /* On failure, retain static control and never attempt re-registration. */
    return status;
}
VOID KvpControlDeregisterLab(KVP_CONTROL_DEVICE_LAB *control)
{
    if (control != NULL && control == g_control && control->registration != NULL) {
        /* Stops new protected dispatch work and waits for admitted work to
         * complete. Storage remains valid until driver unload even after this. */
        ExWaitForRundownProtectionRelease(&control->dispatches);
        NdisDeregisterDeviceEx(control->registration);
        control->registration = NULL;
        /* Keep file_lock and static control storage until the I/O manager's
         * driver unload boundary: deregistration alone does not document a
         * return barrier for a callback that already entered. */
    }
}

