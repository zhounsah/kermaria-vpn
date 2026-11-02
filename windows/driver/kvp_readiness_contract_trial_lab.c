/* LAB_ONLY: syntax validation, not evidence of a live session or pumps. */
#include "kvp_readiness_contract_trial_lab.h"

static ULONG64 KvpReadinessRead64(const UCHAR *p)
{
    ULONG i; ULONG64 n = 0;
    for (i = 0; i < 8; ++i) n |= ((ULONG64)p[i]) << (8 * i);
    return n;
}

int KvpReadinessParseTrialV1(const UCHAR *bytes, ULONG size,
                            KVP_READINESS_REQUEST_TRIAL_LAB *request)
{
    ULONG i; UCHAR nonce = 0, session = 0;
    if (!request) return 0;
    NdisZeroMemory(request, sizeof(*request));
    if (!bytes || size != KVP_READINESS_V1_SIZE ||
        bytes[0] != 'K' || bytes[1] != 'V' || bytes[2] != 'L' || bytes[3] != '1' ||
        bytes[4] != 1 || bytes[5] || bytes[6] || bytes[7] ||
        bytes[64] != KVP_READINESS_V1_REQUIRED_FLAGS || bytes[65] || bytes[66] || bytes[67] ||
        bytes[68] || bytes[69] || bytes[70] || bytes[71]) return 0;
    for (i = 0; i < 16; ++i) { nonce |= bytes[32+i]; session |= bytes[48+i]; }
    if (!nonce || !session || !KvpReadinessRead64(bytes+8) ||
        !KvpReadinessRead64(bytes+16) || !KvpReadinessRead64(bytes+24)) return 0;
    request->luid = KvpReadinessRead64(bytes+8);
    request->instance_generation = KvpReadinessRead64(bytes+16);
    request->availability_epoch = KvpReadinessRead64(bytes+24);
    NdisMoveMemory(request->lease_nonce,bytes+32,16);
    NdisMoveMemory(request->kvp3_session_id,bytes+48,16);
    return 1;
}
