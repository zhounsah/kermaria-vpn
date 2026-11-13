/* LAB_ONLY: wire validation/serialization, not evidence of a live session or pumps. */
#include "kvp_readiness_contract_trial_lab.h"

static ULONG64 KvpReadinessRead64(const UCHAR *p)
{
    ULONG i; ULONG64 n = 0;
    for (i = 0; i < 8; ++i) n |= ((ULONG64)p[i]) << (8 * i);
    return n;
}
static VOID KvpReadinessWrite64(UCHAR *p, ULONG64 n)
{
    ULONG i; for (i=0;i<8;++i) p[i]=(UCHAR)(n>>(8*i));
}
int KvpReadinessEncodeAckTrialV1(const KVP_READINESS_REQUEST_TRIAL_LAB *request,
    ULONG64 deadline, ULONG64 number, UCHAR *bytes, ULONG size)
{
    ULONG i; UCHAR nonce=0, session=0;
    if (!request || !bytes || size!=KVP_READINESS_ACK_V1_SIZE || !deadline || !number ||
        !request->luid || !request->instance_generation || !request->availability_epoch) return 0;
    for(i=0;i<16;++i) { nonce|=request->lease_nonce[i]; session|=request->kvp3_session_id[i]; }
    if (!nonce || !session) return 0;
    NdisZeroMemory(bytes,size);
    bytes[0]='K'; bytes[1]='V'; bytes[2]='L'; bytes[3]='0'; bytes[4]=1;
    KvpReadinessWrite64(bytes+8,request->luid);
    KvpReadinessWrite64(bytes+16,request->instance_generation);
    KvpReadinessWrite64(bytes+24,request->availability_epoch);
    NdisMoveMemory(bytes+32,request->lease_nonce,16);
    NdisMoveMemory(bytes+48,request->kvp3_session_id,16);
    KvpReadinessWrite64(bytes+64,deadline); KvpReadinessWrite64(bytes+72,number);
    return 1;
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
