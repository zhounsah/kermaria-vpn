#include "kvp_data_gate_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

/* User-mode model only. No NDIS, Windows token or real IRP is exercised. */
static pthread_mutex_t indication_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t indication_cond = PTHREAD_COND_INITIALIZER;
static unsigned entered;
static int release_indications;
static KVP_DATA_GATE_LAB gate;
static UCHAR request[KVP_IPC_HEADER_SIZE + KVP_IPC_MIN_FRAME];
static NDIS_STATUS results[KVP_RX_MAX_CONCURRENT];

int KeGetCurrentIrql(void) { return 0; }

NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE adapter, NDIS_HANDLE pool,
    const UCHAR *frame, ULONG length)
{
    assert(adapter && pool && frame && length == KVP_IPC_MIN_FRAME);
    assert(pthread_mutex_lock(&indication_lock) == 0);
    ++entered;
    assert(pthread_cond_broadcast(&indication_cond) == 0);
    while (!release_indications)
        assert(pthread_cond_wait(&indication_cond, &indication_lock) == 0);
    assert(pthread_mutex_unlock(&indication_lock) == 0);
    return NDIS_STATUS_SUCCESS;
}

static void *receive(void *argument)
{
    size_t index = *(size_t *)argument;
    ULONG length = 123;
    results[index] = KvpDataGateRequest(&gate, 123, request, sizeof(request),
                                        NULL, 0, &length);
    assert(length == 0);
    return NULL;
}

static void run_round(void)
{
    KVP_ADAPTER_RESOURCES resources;
    KvpIpcBindingLab binding = {{1}, {2}, 3};
    UCHAR mac[6] = {2, 0, 0, 0, 0, 1};
    ULONG filter = NDIS_PACKET_TYPE_DIRECTED, length;
    UINT read, needed;
    int adapter, pool;
    size_t i, indices[KVP_RX_MAX_CONCURRENT];
    pthread_t threads[KVP_RX_MAX_CONCURRENT];

    memset(&resources, 0, sizeof(resources));
    resources.tx = KvpNdisQueueCreate();
    assert(resources.tx != NULL);
    resources.rx_nbl_pool = &pool;
    KvpOidStateInitialize(&resources.oid);
    assert(KvpOidConfigureIdentity(&resources.oid, mac, 1500) == NDIS_STATUS_SUCCESS);
    assert(KvpOidSet(&resources.oid, OID_GEN_CURRENT_PACKET_FILTER, &filter,
                     sizeof(filter), &read, &needed) == NDIS_STATUS_SUCCESS);
    assert(KvpDataGateInitialize(&gate, 123, &binding, &resources, &adapter, mac) == NDIS_STATUS_SUCCESS);
    memset(request, 0, sizeof(request));
    memcpy(request, "KVK1", 4);
    request[4] = 1; request[5] = KVP_IPC_RX_PUSH;
    request[8] = 1; request[24] = 2; request[40] = 3;
    request[48] = KVP_IPC_MIN_FRAME;
    memcpy(request + KVP_IPC_HEADER_SIZE, mac, sizeof(mac));
    entered = 0;
    release_indications = 0;

    /* This test-only injection reaches the dormant branches. It does not
     * authenticate a service or expose an activation API in the driver. */
    gate.authorized = 1;
    length = 99;
    assert(KvpDataGateRequest(&gate, 124, request, sizeof(request), NULL, 0, &length) == NDIS_STATUS_NOT_ACCEPTED);
    assert(length == 0);
    for (i = 0; i < 3; ++i) {
        static const size_t binding_offsets[] = {8, 24, 40};
        request[binding_offsets[i]] ^= 0x80;
        length = 99;
        assert(KvpDataGateRequest(&gate, 123, request, sizeof(request), NULL, 0, &length) == NDIS_STATUS_INVALID_DATA);
        assert(length == 0 && KvpDataGateActive(&gate) == 0);
        request[binding_offsets[i]] ^= 0x80;
    }
    assert(entered == 0);
    for (i = 0; i < KVP_RX_MAX_CONCURRENT; ++i) {
        indices[i] = i;
        assert(pthread_create(&threads[i], NULL, receive, &indices[i]) == 0);
    }
    assert(pthread_mutex_lock(&indication_lock) == 0);
    while (entered != KVP_RX_MAX_CONCURRENT)
        assert(pthread_cond_wait(&indication_cond, &indication_lock) == 0);
    assert(pthread_mutex_unlock(&indication_lock) == 0);

    assert(KvpDataGateActive(&gate) == KVP_RX_MAX_CONCURRENT);
    length = 99;
    assert(KvpDataGateRequest(&gate, 123, request, sizeof(request), NULL, 0, &length) == NDIS_STATUS_NOT_ACCEPTED);
    assert(length == 0);
    assert(KvpDataGateClose(&gate) == NDIS_STATUS_SUCCESS);
    assert(KvpDataGateClose(&gate) == NDIS_STATUS_SUCCESS);
    length = 99;
    assert(KvpDataGateRequest(&gate, 123, request, sizeof(request), NULL, 0, &length) == NDIS_STATUS_NOT_ACCEPTED);
    assert(length == 0 && KvpDataGateActive(&gate) == KVP_RX_MAX_CONCURRENT);
    assert(pthread_mutex_lock(&indication_lock) == 0);
    release_indications = 1;
    assert(pthread_cond_broadcast(&indication_cond) == 0);
    assert(pthread_mutex_unlock(&indication_lock) == 0);
    for (i = 0; i < KVP_RX_MAX_CONCURRENT; ++i) {
        assert(pthread_join(threads[i], NULL) == 0);
        assert(results[i] == NDIS_STATUS_SUCCESS);
    }
    assert(KvpDataGateActive(&gate) == 0);
    length = 99;
    assert(KvpDataGateRequest(&gate, 123, request, sizeof(request), NULL, 0, &length) == NDIS_STATUS_NOT_ACCEPTED);
    assert(length == 0 && entered == KVP_RX_MAX_CONCURRENT);
    KvpDataGateDestroy(&gate);
    KvpOidStateDestroy(&resources.oid);
    KvpNdisQueueDestroy(resources.tx);
}

int main(void)
{
    unsigned i;
    for (i = 0; i < 25; ++i) run_round();
    puts("LAB_ONLY: saturation et fermeture concurrente de la porte, 25 cycles avec doublures");
    return 0;
}
