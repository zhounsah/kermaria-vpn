/* LAB_ONLY: fake NDIS. A reduced OID MTU is injected solely for the test;
 * the current KvpOidConfigureIdentity API accepts only MTU 1500. */
#include "kvp_data_gate_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static ULONG indications,last_length;
int KeGetCurrentIrql(void) { return 0; }
NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE adapter,NDIS_HANDLE pool,const UCHAR *frame,ULONG length)
{ assert(adapter && pool && frame); ++indications; last_length=length; return NDIS_STATUS_SUCCESS; }
static void request(UCHAR *p,ULONG length,const UCHAR mac[6])
{
    memset(p,0,56+1518); memcpy(p,"KVK1",4); p[4]=1; p[5]=KVP_IPC_RX_PUSH;
    p[8]=1; p[24]=2; p[40]=3; p[48]=(UCHAR)length; p[49]=(UCHAR)(length>>8);
    memcpy(p+56,mac,6);
}
int main(void)
{
    KVP_ADAPTER_RESOURCES resources; KVP_DATA_GATE_LAB gate;
    KvpIpcBindingLab binding={{1},{2},3}; UCHAR mac[6]={2,0,0,0,0,1}, input[56+1518];
    ULONG out,filter=NDIS_PACKET_TYPE_DIRECTED,i; UINT read,needed; int adapter,pool;
    memset(&resources,0,sizeof(resources)); resources.tx=KvpNdisQueueCreate(); assert(resources.tx);
    resources.rx_nbl_pool=&pool; KvpOidStateInitialize(&resources.oid);
    assert(KvpOidConfigureIdentity(&resources.oid,mac,1500)==NDIS_STATUS_SUCCESS);
    assert(KvpOidSet(&resources.oid,OID_GEN_CURRENT_PACKET_FILTER,&filter,sizeof(filter),&read,&needed)==NDIS_STATUS_SUCCESS);
    assert(KvpDataGateInitialize(&gate,123,&binding,&resources,&adapter,mac)==NDIS_STATUS_SUCCESS);
    gate.authorized=1; /* test-only injection; no production activation API */
    request(input,1514,mac);
    assert(KvpDataGateRequestForOperation(&gate,123,KVP_IPC_RX_PUSH,input,56+1514,NULL,0,&out)==NDIS_STATUS_SUCCESS);
    assert(indications==1 && last_length==1514 && out==0);
    for(i=1515;i<=1518;++i) {
        request(input,i,mac);
        assert(KvpDataGateRequestForOperation(&gate,123,KVP_IPC_RX_PUSH,input,56+i,NULL,0,&out)==NDIS_STATUS_INVALID_LENGTH);
        assert(indications==1 && out==0);
    }
    /* Hypothetical reduced MTU: direct mutation is not a production API. */
    NdisAcquireSpinLock(&resources.oid.lock); resources.oid.mtu=1200; NdisReleaseSpinLock(&resources.oid.lock);
    request(input,1214,mac);
    assert(KvpDataGateRequestForOperation(&gate,123,KVP_IPC_RX_PUSH,input,56+1214,NULL,0,&out)==NDIS_STATUS_SUCCESS);
    assert(indications==2 && last_length==1214);
    request(input,1215,mac);
    assert(KvpDataGateRequestForOperation(&gate,123,KVP_IPC_RX_PUSH,input,56+1215,NULL,0,&out)==NDIS_STATUS_INVALID_LENGTH);
    NdisAcquireSpinLock(&resources.oid.lock); resources.oid.identity_ready=0; NdisReleaseSpinLock(&resources.oid.lock);
    request(input,60,mac);
    assert(KvpDataGateRequestForOperation(&gate,123,KVP_IPC_RX_PUSH,input,56+60,NULL,0,&out)==NDIS_STATUS_NOT_ACCEPTED);
    assert(indications==2);
    assert(KvpDataGateClose(&gate)==NDIS_STATUS_SUCCESS); KvpDataGateDestroy(&gate);
    KvpOidStateDestroy(&resources.oid); KvpNdisQueueDestroy(resources.tx);
    puts("LAB_ONLY: limite RX OID et MTU reduit injecte testes avec doublures"); return 0;
}
