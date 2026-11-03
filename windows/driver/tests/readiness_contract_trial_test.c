#include "kvp_readiness_contract_trial_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
int main(void)
{
    UCHAR b[KVP_READINESS_V1_SIZE]={0}, ack[KVP_READINESS_ACK_V1_SIZE]={0}; KVP_READINESS_REQUEST_TRIAL_LAB out;
    memcpy(b,"KVL1",4); b[4]=1; b[8]=1; b[16]=2; b[24]=3; b[32]=4; b[48]=5; b[64]=7;
    assert(KvpReadinessParseTrialV1(b,sizeof(b),&out));
    assert(out.luid==1 && out.instance_generation==2 && out.availability_epoch==3);
    assert(out.lease_nonce[0]==4 && out.kvp3_session_id[0]==5);
    assert(KvpReadinessEncodeAckTrialV1(&out,9,10,ack,sizeof(ack)));
    assert(!memcmp(ack,"KVL0\1\0\0\0",8) && ack[8]==1 && ack[16]==2 && ack[24]==3 &&
        ack[32]==4 && ack[48]==5 && ack[64]==9 && ack[72]==10);
    assert(!KvpReadinessEncodeAckTrialV1(&out,9,0,ack,sizeof(ack)));
    assert(!KvpReadinessEncodeAckTrialV1(&out,9,10,ack,sizeof(ack)-1));
    b[64]=3; assert(!KvpReadinessParseTrialV1(b,sizeof(b),&out));
    assert(!out.luid && !out.instance_generation && !out.availability_epoch);
    b[64]=15; assert(!KvpReadinessParseTrialV1(b,sizeof(b),&out));
    b[64]=7; b[71]=1; assert(!KvpReadinessParseTrialV1(b,sizeof(b),&out)); b[71]=0;
    assert(!KvpReadinessParseTrialV1(b,sizeof(b)-1,&out));
    b[48]=0; assert(!KvpReadinessParseTrialV1(b,sizeof(b),&out)); b[48]=5;
    b[24]=0; assert(!KvpReadinessParseTrialV1(b,sizeof(b),&out));
    assert(!KvpReadinessParseTrialV1(NULL,0,&out));
    puts("LAB_ONLY: KVL1 syntaxe stricte, aucune admission ni preuve QUIC");
    return 0;
}
