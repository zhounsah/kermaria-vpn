#include "kvp_data_gate_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int entered, release_rx, indications, test_irql;
int KeGetCurrentIrql(void) { return test_irql; }
static KVP_DATA_GATE_LAB gate;
static UCHAR request[116];
static ULONG result_length;
static NDIS_STATUS result;
NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE adapter, NDIS_HANDLE pool, const UCHAR *frame, ULONG length)
{
    assert(adapter && pool && frame && length == 60);
    pthread_mutex_lock(&lock); ++indications; entered = 1; pthread_cond_broadcast(&cond);
    while (!release_rx) pthread_cond_wait(&cond, &lock);
    pthread_mutex_unlock(&lock);
    return NDIS_STATUS_SUCCESS;
}
static void *receive_thread(void *arg)
{
    (void)arg; result = KvpDataGateRequest(&gate, 123, request, sizeof(request), NULL, 0, &result_length); return NULL;
}
int main(void)
{
    KVP_ADAPTER_RESOURCES resources;
    KvpIpcBindingLab binding = {{1}, {2}, 3};
    UCHAR mac[6] = {2,0,0,0,0,1}, output[1518], frame[60] = {0};
    NET_BUFFER buffer = {sizeof(frame), frame, NULL};
    ULONG out; UINT read, needed; ULONG filter = NDIS_PACKET_TYPE_DIRECTED;
    pthread_t thread;
    int adapter, pool;
    memset(&resources, 0, sizeof(resources));
    resources.tx = KvpNdisQueueCreate(); assert(resources.tx);
    resources.rx_nbl_pool = &pool; KvpOidStateInitialize(&resources.oid);
    assert(KvpOidConfigureIdentity(&resources.oid, mac, 1500) == NDIS_STATUS_SUCCESS);
    assert(KvpOidSet(&resources.oid, OID_GEN_CURRENT_PACKET_FILTER, &filter, sizeof(filter), &read, &needed) == NDIS_STATUS_SUCCESS);
    assert(KvpDataGateInitialize(&gate, 123, &binding, &resources, &adapter, mac) == NDIS_STATUS_SUCCESS);
    memcpy(request, "KVK1", 4); request[4]=1; request[5]=1; request[8]=1; request[24]=2; request[40]=3;
    test_irql = DISPATCH_LEVEL + 1; out = 99;
    assert(KvpDataGateRequest(&gate, 123, request, 56, output, sizeof(output), &out) == NDIS_STATUS_INVALID_DATA && out == 99);
    assert(KvpDataGateClose(&gate) == NDIS_STATUS_INVALID_DATA);
    assert(KvpDataGateActive(&gate) == ~(ULONG)0);
    test_irql = 0;
    assert(KvpNdisQueuePushNetBuffer(resources.tx, &buffer) == NDIS_STATUS_SUCCESS);
    assert(KvpDataGateRequest(&gate, 123, request, 56, output, sizeof(output), &out) == NDIS_STATUS_NOT_ACCEPTED);
    assert(out == 0 && resources.tx->count == 1);
    /* TEST-ONLY injection: production module has no activation function. */
    gate.authorized = 1;
    assert(KvpDataGateRequest(&gate, 124, request, 56, output, sizeof(output), &out) == NDIS_STATUS_NOT_ACCEPTED);
    request[24] = 9;
    assert(KvpDataGateRequest(&gate, 123, request, 56, output, sizeof(output), &out) == NDIS_STATUS_INVALID_DATA);
    request[24] = 2;
    assert(KvpDataGateRequest(&gate, 123, request, 56, output, 59, &out) == NDIS_STATUS_BUFFER_TOO_SHORT && out == 60);
    assert(KvpDataGateRequest(&gate, 123, request, 56, output, sizeof(output), &out) == NDIS_STATUS_SUCCESS && out == 60);
    request[5] = 2; request[48] = 60; memcpy(request + 56, mac, 6);
    assert(pthread_create(&thread, NULL, receive_thread, NULL) == 0);
    pthread_mutex_lock(&lock); while (!entered) pthread_cond_wait(&cond, &lock); pthread_mutex_unlock(&lock);
    assert(KvpDataGateActive(&gate) == 1);
    assert(KvpDataGateClose(&gate) == NDIS_STATUS_SUCCESS);
    assert(KvpDataGateRequest(&gate, 123, request, sizeof(request), output, sizeof(output), &out) == NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpDataGateActive(&gate) == 1);
    pthread_mutex_lock(&lock); release_rx = 1; pthread_cond_broadcast(&cond); pthread_mutex_unlock(&lock);
    assert(pthread_join(thread, NULL) == 0 && result == NDIS_STATUS_SUCCESS && indications == 1);
    assert(KvpDataGateActive(&gate) == 0);
    assert(resources.tx->closed == 0 && resources.tx->count == 0);
    KvpDataGateDestroy(&gate);
    /* A new, separately admitted session must be able to use the adapter's
     * queue. An old KVK1 generation is still refused. */
    binding.generation = 4;
    assert(KvpDataGateInitialize(&gate, 123, &binding, &resources, &adapter, mac) == NDIS_STATUS_SUCCESS);
    gate.authorized = 1; /* TEST ONLY: no production activation API exists. */
    memset(request, 0, sizeof(request)); memcpy(request, "KVK1", 4);
    request[4] = 1; request[5] = 1; request[8] = 1; request[24] = 2; request[40] = 3;
    assert(KvpNdisQueuePushNetBuffer(resources.tx, &buffer) == NDIS_STATUS_SUCCESS);
    assert(KvpDataGateRequest(&gate, 123, request, 56, output, sizeof(output), &out) == NDIS_STATUS_INVALID_DATA);
    request[40] = 4;
    assert(KvpDataGateRequest(&gate, 123, request, 56, output, sizeof(output), &out) == NDIS_STATUS_SUCCESS && out == 60);
    assert(KvpDataGateClose(&gate) == NDIS_STATUS_SUCCESS);
    KvpDataGateDestroy(&gate); KvpOidStateDestroy(&resources.oid); KvpNdisQueueDestroy(resources.tx);
    puts("LAB_ONLY data gate: fail closed, copies, close and separately admitted reconnect"); return 0;
}
