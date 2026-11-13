#ifndef KVP_LINK_ADMISSION_LAB_H
#define KVP_LINK_ADMISSION_LAB_H
#include "kvp_ndis.h"

/* LAB_ONLY internal readiness barrier. No IOCTL or user-supplied boolean
 * establishes authenticated QUIC; only a trusted, validated caller may
 * report these facts. This module NEVER emits an NDIS Connected status.
 * A Ready snapshot is NOT a lifetime pin: callers must separately hold the
 * adapter/session rundown and serialize indication with Pause/Halt. */
typedef struct _KVP_LINK_ADMISSION_LAB {
    NDIS_SPIN_LOCK lock;
    ULONG64 epoch, generation;
    int paused, removed, quic_authenticated, lease_active;
    int tx_consumer_running, rx_consumer_running;
} KVP_LINK_ADMISSION_LAB;

VOID KvpLinkAdmissionInitialize(KVP_LINK_ADMISSION_LAB *state);
VOID KvpLinkAdmissionDestroy(KVP_LINK_ADMISSION_LAB *state);
ULONG64 KvpLinkAdmissionResume(KVP_LINK_ADMISSION_LAB *state);
int KvpLinkAdmissionQuicVerified(KVP_LINK_ADMISSION_LAB *state,
    ULONG64 epoch, ULONG64 instance_generation);
int KvpLinkAdmissionLeaseActive(KVP_LINK_ADMISSION_LAB *state,
    ULONG64 epoch, ULONG64 instance_generation);
int KvpLinkAdmissionConsumersRunning(KVP_LINK_ADMISSION_LAB *state,
    ULONG64 epoch, ULONG64 instance_generation, int tx, int rx);
/* A consumer failure revokes the entire epoch. A delayed notification from
 * an older epoch must never revoke a newer session. */
int KvpLinkAdmissionConsumerStopped(KVP_LINK_ADMISSION_LAB *state,
    ULONG64 epoch, ULONG64 instance_generation);
int KvpLinkAdmissionIsReady(KVP_LINK_ADMISSION_LAB *state, ULONG64 epoch);
VOID KvpLinkAdmissionInvalidate(KVP_LINK_ADMISSION_LAB *state);
VOID KvpLinkAdmissionRemove(KVP_LINK_ADMISSION_LAB *state);
#endif
