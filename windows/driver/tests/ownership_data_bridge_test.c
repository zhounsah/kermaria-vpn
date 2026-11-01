#include "kvp_data_bridge_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static KVP_DATA_GATE_LAB gate;
static int adapter, pool, indicated;
int KeGetCurrentIrql(void) { return 0; }
NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE a, NDIS_HANDLE p, const UCHAR *frame, ULONG length)
{
    assert(a==&adapter && p==&pool && frame && length==60); ++indicated; return NDIS_STATUS_SUCCESS;
}
static KVP_DATA_GATE_LAB *resolve(PVOID ptr) { assert(ptr==&adapter); return &gate; }
int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry;
    KVP_INSTANCE_ENTRY_LAB instance;
    KVP_FILE_BINDING_LAB file;
    KVP_ADAPTER_RESOURCES resources;
    KvpIpcBindingLab binding={{1},{2},0};
    UCHAR mac[6]={2,0,0,0,0,1}, id[16]={1}, frame[60]={0}, buffer[1518]={0};
    NET_BUFFER nb={sizeof(frame),frame,NULL};
    ULONG out; int pause_ready;
    memset(&resources,0,sizeof(resources));
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS); KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry,&instance,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&file,&registry);
    assert(KvpFileBindingBind(&file,42,instance.generation)==NDIS_STATUS_SUCCESS);
    binding.generation=instance.generation;
    resources.tx=KvpNdisQueueCreate(); assert(resources.tx);
    resources.rx_nbl_pool=&pool; KvpOidStateInitialize(&resources.oid);
    KvpLifecycleInitialize(&resources.lifecycle);
    assert(KvpDataGateInitialize(&gate,42,&binding,&resources,&adapter,mac)==NDIS_STATUS_SUCCESS);
    memcpy(buffer,"KVK1",4); buffer[4]=1; buffer[5]=KVP_IPC_TX_PULL;
    buffer[8]=1; buffer[24]=2; buffer[40]=(UCHAR)binding.generation;
    assert(KvpNdisQueuePushNetBuffer(resources.tx,&nb)==NDIS_STATUS_SUCCESS);
    assert(KvpDataBridgeRequestLab(&file,resolve,KVP_IPC_TX_PULL,buffer,56,buffer,sizeof(buffer),&out,&pause_ready)==NDIS_STATUS_PAUSED);
    assert(KvpLifecycleRestart(&resources.lifecycle)==NDIS_STATUS_SUCCESS);
    assert(KvpDataBridgeRequestLab(&file,resolve,KVP_IPC_TX_PULL,buffer,56,buffer,sizeof(buffer),&out,&pause_ready)==NDIS_STATUS_NOT_ACCEPTED);
    assert(resources.tx->count==1 && out==0 && !pause_ready && !indicated);
    gate.authorized=1; /* TEST ONLY: no production activation function exists. */
    assert(KvpDataBridgeRequestLab(&file,resolve,KVP_IPC_RX_PUSH,buffer,56,buffer,sizeof(buffer),&out,&pause_ready)==NDIS_STATUS_INVALID_DATA);
    assert(resources.tx->count==1 && !indicated);
    gate.binding.generation++;
    assert(KvpDataBridgeRequestLab(&file,resolve,KVP_IPC_TX_PULL,buffer,56,buffer,sizeof(buffer),&out,&pause_ready)==NDIS_STATUS_NOT_ACCEPTED);
    gate.binding.generation--;
    gate.binding.instance[0]=9;
    assert(KvpDataBridgeRequestLab(&file,resolve,KVP_IPC_TX_PULL,buffer,56,buffer,sizeof(buffer),&out,&pause_ready)==NDIS_STATUS_NOT_ACCEPTED);
    gate.binding.instance[0]=1;
    gate.mac[5] ^= 1;
    assert(KvpDataBridgeRequestLab(&file,resolve,KVP_IPC_TX_PULL,buffer,56,buffer,sizeof(buffer),&out,&pause_ready)==NDIS_STATUS_NOT_ACCEPTED);
    gate.mac[5] ^= 1;
    assert(KvpDataBridgeRequestLab(&file,resolve,KVP_IPC_TX_PULL,buffer,56,buffer,sizeof(buffer),&out,&pause_ready)==NDIS_STATUS_SUCCESS);
    assert(out==60 && resources.tx->count==0 && !pause_ready);
    assert(KvpFileBindingClose(&file)==NDIS_STATUS_SUCCESS);
    assert(KvpDataBridgeRequestLab(&file,resolve,KVP_IPC_TX_PULL,buffer,56,buffer,sizeof(buffer),&out,&pause_ready)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpDataGateClose(&gate)==NDIS_STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
    assert(KvpLifecyclePause(&resources.lifecycle)==NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&file); KvpDataGateDestroy(&gate);
    KvpNdisQueueDestroy(resources.tx); KvpOidStateDestroy(&resources.oid);
    KvpLifecycleDestroy(&resources.lifecycle); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: closed gate, opcode, generation and aliased buffered TX model"); return 0;
}
