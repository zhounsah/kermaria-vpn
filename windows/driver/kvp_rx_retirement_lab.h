#ifndef KVP_RX_RETIREMENT_LAB_H
#define KVP_RX_RETIREMENT_LAB_H
/* LAB_ONLY model. Not an IPC/NDIS integration or an unload barrier. */
#include "kvp_instance_registry_lab.h"
#include "ndis_rx_detached_lab.h"
#if !defined(KVP_LAB_DATA_CANDIDATE) || !KVP_LAB_DATA_CANDIDATE
#error RX retirement model is restricted to the isolated LAB_ONLY candidate.
#endif
#define KVP_RX_RETIRE_LIVE 1
#define KVP_RX_RETIRE_SEALED 2
#define KVP_RX_RETIRE_FINALIZING 3
#define KVP_RX_RETIRE_DONE 4

typedef struct _KVP_RX_RETIREMENT_LAB {
    NDIS_SPIN_LOCK lock;
    KVP_RX_DETACHED_QUEUE queue;
    KVP_INSTANCE_REGISTRY_LAB *registry;
    KVP_INSTANCE_ENTRY_LAB *entry;
    PVOID claimant;
    ULONG64 luid, generation, incarnation;
    int phase;
} KVP_RX_RETIREMENT_LAB;
typedef struct _KVP_RX_RETIREMENT_TICKET {
    KVP_RX_RETIREMENT_LAB *owner;
    ULONG64 incarnation;
    KVP_RX_DETACHED_TICKET inner;
} KVP_RX_RETIREMENT_TICKET;
/* Caller owns the old exclusive claim, has unpublished its session, has drained
 * all producers outside this queue, and keeps this distinct, uninitialized
 * owner private until Init returns. This unit does not enforce those steps.
 * Init pins
 * the PnP generation before an
 * atomic transfer from old_claimant to owner. Concurrent transfers from the
 * same old claimant cannot both succeed. The old claimant must stay unique
 * through the transfer; after success the owner itself is the new token. The
 * owner and registry must outlive every method invocation, including late
 * entrants; DONE is not an I/O manager or driver-unload rundown barrier.
 * Ticket incarnations prevent accidental reuse after reinitialization within
 * one registry lifetime, but do not permit dereferencing freed owner storage
 * or callbacks after driver unload. Halt integration is still unproven. */
NDIS_STATUS KvpRxRetirementInitialize(KVP_RX_RETIREMENT_LAB *owner,
    KVP_INSTANCE_REGISTRY_LAB *registry, ULONG64 luid, ULONG64 generation, PVOID old_claimant);
/* Caller quiesces all entrants and verifies DONE before destruction. */
VOID KvpRxRetirementDestroy(KVP_RX_RETIREMENT_LAB *owner);
NDIS_STATUS KvpRxRetirementStage(KVP_RX_RETIREMENT_LAB *owner, const UCHAR *frame,
    ULONG length, KVP_RX_RETIREMENT_TICKET *ticket);
/* Dispatch owns proof that IRP completion and file/session release preceded Commit. */
NDIS_STATUS KvpRxRetirementCommit(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_TICKET *ticket);
NDIS_STATUS KvpRxRetirementDiscard(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_TICKET *ticket);
NDIS_STATUS KvpRxRetirementTake(KVP_RX_RETIREMENT_LAB *owner, UCHAR *destination,
    ULONG capacity, ULONG *length, KVP_RX_RETIREMENT_TICKET *ticket);
/* Seal is nonblocking. Existing Take reservations may finish; the last
 * Release performs exactly one purge-before-claim-release and unpins PnP. */
VOID KvpRxRetirementSeal(KVP_RX_RETIREMENT_LAB *owner);
NDIS_STATUS KvpRxRetirementRelease(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_TICKET *ticket);
int KvpRxRetirementPhase(KVP_RX_RETIREMENT_LAB *owner);
#endif
