#ifndef KVP_READINESS_CONTRACT_TRIAL_LAB_H
#define KVP_READINESS_CONTRACT_TRIAL_LAB_H
#include "kvp_ndis.h"

/* LAB_ONLY wire parser only: NO authorization, NO IOCTL and NO link effect.
 * The three flags are broker assertions, never cryptographic QUIC proof. */
#define KVP_READINESS_V1_SIZE 72
#define KVP_READINESS_V1_REQUIRED_FLAGS 7u
typedef struct _KVP_READINESS_REQUEST_TRIAL_LAB {
    ULONG64 luid, instance_generation, availability_epoch;
    UCHAR lease_nonce[16], kvp3_session_id[16];
} KVP_READINESS_REQUEST_TRIAL_LAB;
int KvpReadinessParseTrialV1(const UCHAR *bytes, ULONG size,
                            KVP_READINESS_REQUEST_TRIAL_LAB *request);
#endif
