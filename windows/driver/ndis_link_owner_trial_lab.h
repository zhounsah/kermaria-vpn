#ifndef KVP_NDIS_LINK_OWNER_TRIAL_LAB_H
#define KVP_NDIS_LINK_OWNER_TRIAL_LAB_H
#include "kvp_ndis.h"

/* LAB_ONLY: timer owned by the DATA_TRIAL miniport; no readiness IOCTL.
 * Storage and miniport must remain live until Destroy returns. External owner
 * serializes Initialize/Destroy against ALL API callers. Never destroy from a
 * timer callback or from an indication. No function authenticates QUIC. */
typedef struct _KVP_LINK_OWNER_TRIAL_LAB {
    NDIS_SPIN_LOCK lock;
    NDIS_HANDLE timer, miniport;
    ULONG64 epoch, deadline, last_time;
    int active, stopped, removed, indicating, indicated, force_disconnect;
} KVP_LINK_OWNER_TRIAL_LAB;

NDIS_STATUS KvpLinkOwnerTrialInitialize(KVP_LINK_OWNER_TRIAL_LAB *owner, NDIS_HANDLE miniport);
/* Hard-deny until Pause drains all in-flight indications and the verified
 * session, consumers and kernel lease are bound to the same lifetime. */
ULONG64 KvpLinkOwnerTrialAdmit(KVP_LINK_OWNER_TRIAL_LAB *owner, ULONG64 deadline);
int KvpLinkOwnerTrialRenew(KVP_LINK_OWNER_TRIAL_LAB *owner, ULONG64 epoch,
                           ULONG64 previous_deadline, ULONG64 deadline);
VOID KvpLinkOwnerTrialStop(KVP_LINK_OWNER_TRIAL_LAB *owner);
int KvpLinkOwnerTrialResume(KVP_LINK_OWNER_TRIAL_LAB *owner);
VOID KvpLinkOwnerTrialRemove(KVP_LINK_OWNER_TRIAL_LAB *owner);
/* PASSIVE_LEVEL; must not race a caller and cannot run on the timer stack. */
VOID KvpLinkOwnerTrialDestroy(KVP_LINK_OWNER_TRIAL_LAB *owner);
#endif
