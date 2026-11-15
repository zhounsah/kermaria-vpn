/* LAB_ONLY; service identity and signed server admission are external. */
#include "kvp_session_lease_lab.h"
static int KvpLeaseNonzero(const UCHAR *value, ULONG length)
{
    ULONG i; UCHAR bits = 0;
    for (i = 0; i < length; ++i) bits = (UCHAR)(bits | value[i]);
    return bits != 0;
}
static int KvpLeaseEqual(const UCHAR *a, const UCHAR *b, ULONG length)
{
    ULONG i; for (i = 0; i < length; ++i) if (a[i] != b[i]) return 0; return 1;
}
static int KvpLeaseTtlValid(ULONG64 ttl)
{
    return ttl >= KVP_LEASE_MIN_TICKS && ttl <= KVP_LEASE_MAX_TICKS;
}
static ULONG64 KvpLeaseTime(VOID)
{
    ULONG64 qpc;
    return KeQueryInterruptTimePrecise(&qpc);
}
static VOID KvpLeaseSealLocked(KVP_SESSION_LEASE_LAB *lease)
{
    lease->active = 0; lease->sealed = 1;
    NdisZeroMemory(&lease->session, sizeof(lease->session));
}
NDIS_STATUS KvpSessionLeaseInitialize(KVP_SESSION_LEASE_LAB *lease, KVP_FILE_BINDING_LAB *file)
{
    int reserved = 0;
    if (!lease || !file || KeGetCurrentIrql() > DISPATCH_LEVEL) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&file->lock);
    if (!file->closed && file->bound && !file->lease_slot_claimed) {
        file->lease_slot_claimed = 1;
        reserved = 1;
    }
    NdisReleaseSpinLock(&file->lock);
    if (!reserved) return NDIS_STATUS_NOT_ACCEPTED;
    NdisZeroMemory(lease, sizeof(*lease));
    NdisAllocateSpinLock(&lease->lock);
    lease->file = file;
    return NDIS_STATUS_SUCCESS;
}
NDIS_STATUS KvpSessionLeaseAdmit(KVP_SESSION_LEASE_LAB *lease,
    const UCHAR instance_id[16], const UCHAR mac[6], ULONG64 luid, ULONG64 generation,
    const UCHAR organization[16], const UCHAR nonce[16], ULONG64 ttl, ULONG64 *deadline)
{
    KVP_INSTANCE_ENTRY_LAB *entry;
    ULONG64 now;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!deadline || KeGetCurrentIrql() > DISPATCH_LEVEL) return NDIS_STATUS_INVALID_DATA;
    *deadline = 0;
    if (!lease || !lease->file || !instance_id || !mac || !organization || !nonce || !luid || !generation ||
        !KvpLeaseNonzero(instance_id,16) || !KvpLeaseNonzero(organization,16) || !KvpLeaseNonzero(nonce,16) ||
        !KvpLeaseTtlValid(ttl)) return NDIS_STATUS_INVALID_DATA;
    entry = KvpFileBindingAcquire(lease->file);
    if (!entry) return NDIS_STATUS_NOT_ACCEPTED;
    if (entry->has_identity && entry->luid == luid && entry->generation == generation &&
        KvpLeaseEqual(entry->instance_id,instance_id,16) && KvpLeaseEqual(entry->mac,mac,6)) {
        NdisAcquireSpinLock(&lease->lock);
        if (!lease->active && !lease->sealed) {
            now = KvpLeaseTime();
            if (now <= ~(ULONG64)0 - ttl) {
                lease->session.luid = luid;
                lease->session.instance_generation = generation;
                lease->session.deadline = now + ttl;
                NdisMoveMemory(lease->session.instance_id,entry->instance_id,16);
                NdisMoveMemory(lease->session.mac,entry->mac,6);
                NdisMoveMemory(lease->session.organization,organization,16);
                NdisMoveMemory(lease->session.nonce,nonce,16);
                NdisMoveMemory(lease->revocation_nonce,nonce,16);
                lease->admitted_once = 1;
                lease->last_time = now; lease->active = 1;
                *deadline = lease->session.deadline;
                status = NDIS_STATUS_SUCCESS;
            }
        }
        NdisReleaseSpinLock(&lease->lock);
    }
    KvpFileBindingRelease(lease->file,entry);
    return status;
}
NDIS_STATUS KvpSessionLeaseRenew(KVP_SESSION_LEASE_LAB *lease,
    const UCHAR nonce[16], ULONG64 previous_deadline, ULONG64 ttl, ULONG64 *deadline)
{
    KVP_INSTANCE_ENTRY_LAB *entry;
    ULONG64 now;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!deadline || KeGetCurrentIrql() > DISPATCH_LEVEL) return NDIS_STATUS_INVALID_DATA;
    *deadline = 0;
    if (!lease || !lease->file || !nonce || !KvpLeaseNonzero(nonce,16) || !KvpLeaseTtlValid(ttl))
        return NDIS_STATUS_INVALID_DATA;
    entry = KvpFileBindingAcquire(lease->file);
    if (!entry) { KvpSessionLeaseRevoke(lease); return NDIS_STATUS_NOT_ACCEPTED; }
    NdisAcquireSpinLock(&lease->lock);
    if (lease->active && !lease->sealed) {
        now = KvpLeaseTime();
        if (now < lease->last_time || now >= lease->session.deadline ||
            entry->luid != lease->session.luid || entry->generation != lease->session.instance_generation) {
            KvpLeaseSealLocked(lease);
        } else {
            lease->last_time = now;
            if (KvpLeaseEqual(nonce,lease->session.nonce,16) && previous_deadline == lease->session.deadline &&
                now <= ~(ULONG64)0 - ttl && now + ttl > lease->session.deadline) {
                lease->session.deadline = now + ttl; *deadline = lease->session.deadline;
                status = NDIS_STATUS_SUCCESS;
            }
        }
    }
    NdisReleaseSpinLock(&lease->lock);
    KvpFileBindingRelease(lease->file,entry);
    return status;
}
NDIS_STATUS KvpSessionLeaseInspect(KVP_SESSION_LEASE_LAB *lease, KVP_SESSION_SNAPSHOT_LAB *snapshot)
{
    KVP_INSTANCE_ENTRY_LAB *entry;
    ULONG64 now;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!snapshot || KeGetCurrentIrql() > DISPATCH_LEVEL) return NDIS_STATUS_INVALID_DATA;
    NdisZeroMemory(snapshot,sizeof(*snapshot));
    if (!lease || !lease->file) return NDIS_STATUS_INVALID_DATA;
    entry = KvpFileBindingAcquire(lease->file);
    if (!entry) { KvpSessionLeaseRevoke(lease); return NDIS_STATUS_NOT_ACCEPTED; }
    NdisAcquireSpinLock(&lease->lock);
    if (lease->active && !lease->sealed) {
        now = KvpLeaseTime();
        if (now < lease->last_time || now >= lease->session.deadline ||
            entry->luid != lease->session.luid || entry->generation != lease->session.instance_generation) {
            KvpLeaseSealLocked(lease);
        } else {
            lease->last_time = now; NdisMoveMemory(snapshot,&lease->session,sizeof(*snapshot));
            snapshot->observed_time = now;
            status = NDIS_STATUS_SUCCESS;
        }
    }
    NdisReleaseSpinLock(&lease->lock);
    KvpFileBindingRelease(lease->file,entry);
    return status;
}
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
BOOLEAN KvpSessionLeaseCurrentForData(KVP_SESSION_LEASE_LAB *lease,
    const KVP_INSTANCE_ENTRY_LAB *entry)
{
    ULONG64 now;
    BOOLEAN accepted = FALSE;
    if (!lease || !entry || KeGetCurrentIrql() > DISPATCH_LEVEL) return FALSE;
    NdisAcquireSpinLock(&lease->lock);
    if (lease->active && !lease->sealed) {
        now = KvpLeaseTime();
        if (now < lease->last_time || now >= lease->session.deadline ||
            !entry->has_identity || entry->luid != lease->session.luid ||
            entry->generation != lease->session.instance_generation ||
            !KvpLeaseEqual(entry->instance_id, lease->session.instance_id, 16) ||
            !KvpLeaseEqual(entry->mac, lease->session.mac, 6)) {
            KvpLeaseSealLocked(lease);
        } else {
            lease->last_time = now;
            accepted = (BOOLEAN)1;
        }
    }
    NdisReleaseSpinLock(&lease->lock);
    return accepted;
}
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
BOOLEAN KvpSessionLeaseMatchTrial(KVP_SESSION_LEASE_LAB *lease,
    const KVP_INSTANCE_ENTRY_LAB *entry, const UCHAR nonce[16], ULONG64 *deadline,
    BOOLEAN *terminal)
{
    ULONG64 now;
    BOOLEAN accepted = FALSE;
    if (!deadline || !terminal) return FALSE;
    *deadline = 0; *terminal = FALSE;
    if (!lease || !entry || !nonce || KeGetCurrentIrql() > DISPATCH_LEVEL) return FALSE;
    NdisAcquireSpinLock(&lease->lock);
    if (!lease->active || lease->sealed) {
        KvpLeaseSealLocked(lease);
        *terminal = (BOOLEAN)1;
    } else {
        now = KvpLeaseTime();
        if (now < lease->last_time || now >= lease->session.deadline ||
            !entry->has_identity || entry->luid != lease->session.luid ||
            entry->generation != lease->session.instance_generation ||
            !KvpLeaseEqual(entry->instance_id, lease->session.instance_id, 16) ||
            !KvpLeaseEqual(entry->mac, lease->session.mac, 6)) {
            KvpLeaseSealLocked(lease);
            *terminal = (BOOLEAN)1;
        } else {
            lease->last_time = now;
            if (KvpLeaseEqual(nonce,lease->session.nonce,16)) {
                *deadline = lease->session.deadline;
                accepted = (BOOLEAN)1;
            }
        }
    }
    NdisReleaseSpinLock(&lease->lock);
    return accepted;
}
#endif
#endif
NDIS_STATUS KvpSessionLeaseRevoke(KVP_SESSION_LEASE_LAB *lease)
{
    if (!lease || KeGetCurrentIrql() > DISPATCH_LEVEL) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&lease->lock);
    KvpLeaseSealLocked(lease);
    NdisReleaseSpinLock(&lease->lock);
    return NDIS_STATUS_SUCCESS;
}
BOOLEAN KvpSessionLeaseMatchesRevocation(KVP_SESSION_LEASE_LAB *lease, const UCHAR nonce[16])
{
    BOOLEAN matches;
    if (!lease || !nonce || KeGetCurrentIrql() > DISPATCH_LEVEL) return FALSE;
    NdisAcquireSpinLock(&lease->lock);
    matches = (BOOLEAN)(lease->admitted_once &&
        KvpLeaseEqual(lease->revocation_nonce,nonce,16));
    NdisReleaseSpinLock(&lease->lock);
    return matches;
}
VOID KvpSessionLeaseDestroy(KVP_SESSION_LEASE_LAB *lease)
{
    NdisZeroMemory(lease->revocation_nonce,sizeof(lease->revocation_nonce));
    lease->admitted_once = 0;
    NdisFreeSpinLock(&lease->lock);
}
