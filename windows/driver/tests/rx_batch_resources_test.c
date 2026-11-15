/* Resource integration doubles: pool creation failure and destruction order. */
#include "ndis_rx_batch_lab.h"
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
int kvp_test_alloc_fail_after=-1;
static int fail_batch, nbl_alive, batch_alive;
KVP_NDIS_QUEUE *KvpNdisQueueCreate(VOID) { return (KVP_NDIS_QUEUE *)calloc(1,sizeof(KVP_NDIS_QUEUE)); }
VOID KvpNdisQueueDestroy(KVP_NDIS_QUEUE *p) { free(p); }
NDIS_HANDLE NdisAllocateNetBufferListPool(NDIS_HANDLE h,const NET_BUFFER_LIST_POOL_PARAMETERS *p)
{ assert(h && p && !nbl_alive);nbl_alive=1;return malloc(1); }
void NdisFreeNetBufferListPool(NDIS_HANDLE p)
{ assert(p && nbl_alive && !batch_alive);nbl_alive=0;free(p); }
KVP_RX_BATCH_POOL_LAB *KvpRxBatchPoolCreate(NDIS_HANDLE h,NDIS_HANDLE p)
{ assert(h && p && nbl_alive && !batch_alive);if(fail_batch)return NULL;batch_alive=1;return (KVP_RX_BATCH_POOL_LAB *)malloc(1); }
VOID KvpRxBatchPoolDestroy(KVP_RX_BATCH_POOL_LAB *p)
{ if(p){assert(batch_alive && nbl_alive);batch_alive=0;free(p);} }
int main(void)
{
    KVP_ADAPTER_RESOURCES r; int adapter;
    fail_batch=1;assert(KvpResourcesInitialize(&r,&adapter)==NDIS_STATUS_RESOURCES);
    assert(!r.initialized && !nbl_alive && !batch_alive);
    fail_batch=0;assert(KvpResourcesInitialize(&r,&adapter)==NDIS_STATUS_SUCCESS);
    assert(r.rx_batch_pool && nbl_alive && batch_alive);
    KvpResourcesDestroy(&r);assert(!r.initialized && !nbl_alive && !batch_alive);
    puts("RX batch: initialisation et destruction conditionnelles V2: PASS");return 0;
}
