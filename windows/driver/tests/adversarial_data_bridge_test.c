/* LAB_ONLY: pthread and fake NDIS. Does not execute Windows, IRPs or a NIC. */
#include "kvp_data_bridge_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>

static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB instance;
static KVP_FILE_BINDING_LAB file;
static KVP_ADAPTER_RESOURCES resources;
static KVP_DATA_GATE_LAB gate;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int entered, resume_rx, cleanup_done, halt_done, ready;
static NDIS_STATUS rx_result;
static UCHAR rx_request[116];
static int adapter, pool;

int KeGetCurrentIrql(void) { return 0; }
NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE miniport, NDIS_HANDLE nbl_pool,
    const UCHAR *frame, ULONG length)
{
    assert(miniport == &adapter && nbl_pool == &pool && frame && length == 60);
    assert(pthread_mutex_lock(&lock) == 0); entered = 1;
    assert(pthread_cond_broadcast(&cond) == 0);
    while (!resume_rx) assert(pthread_cond_wait(&cond, &lock) == 0);
    assert(pthread_mutex_unlock(&lock) == 0); return NDIS_STATUS_SUCCESS;
}
static KVP_DATA_GATE_LAB *resolve(PVOID value) { return value == &adapter ? &gate : NULL; }
static void header(UCHAR *p, UCHAR operation, ULONG64 generation)
{
    unsigned i; memset(p, 0, 56); memcpy(p, "KVK1", 4);
    p[4] = 1; p[5] = operation; p[8] = 1; p[24] = 2;
    for (i = 0; i < 8; ++i) p[40 + i] = (UCHAR)(generation >> (8 * i));
}
static void *rx_worker(void *unused)
{
    ULONG out; (void)unused;
    rx_result = KvpDataBridgeRequestLab(&file, resolve, KVP_IPC_RX_PUSH,
        rx_request, sizeof(rx_request), NULL, 0, &out, &ready);
    assert(out == 0); return NULL;
}
static void *cleanup_worker(void *unused)
{
    (void)unused; assert(KvpFileBindingClose(&file) == NDIS_STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock) == 0); cleanup_done = 1;
    assert(pthread_cond_broadcast(&cond) == 0); assert(pthread_mutex_unlock(&lock) == 0); return NULL;
}
static void *halt_worker(void *unused)
{
    (void)unused; assert(KvpInstanceWithdrawAndDrain(&registry, &instance) == NDIS_STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock) == 0); halt_done = 1;
    assert(pthread_cond_broadcast(&cond) == 0); assert(pthread_mutex_unlock(&lock) == 0); return NULL;
}
int main(void)
{
    KvpIpcBindingLab binding = {{1}, {2}, 0};
    UCHAR mac[6] = {2,0,0,0,0,1}, request[56], out[1518], frames[3][60] = {{0x11}, {0x22}, {0x33}};
    NET_BUFFER buffers[3] = {{60, frames[0], &buffers[1]}, {60, frames[1], &buffers[2]}, {60, frames[2], NULL}};
    NET_BUFFER_LIST nbl = {.first = buffers};
    ULONG size, filter = NDIS_PACKET_TYPE_DIRECTED; UINT read, needed;
    int pause_ready; unsigned i; pthread_t rx, cleanup_thread, halt_thread;
    assert(KvpInstanceRegistryInitialize(&registry, 100) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry, &instance, 42, &adapter, binding.instance, mac) == NDIS_STATUS_SUCCESS);
    binding.generation = instance.generation;
    KvpFileBindingInitialize(&file, &registry);
    assert(KvpFileBindingBind(&file, 42, instance.generation) == NDIS_STATUS_SUCCESS);
    memset(&resources, 0, sizeof(resources)); resources.tx = KvpNdisQueueCreate(); assert(resources.tx);
    resources.rx_nbl_pool = &pool; KvpLifecycleInitialize(&resources.lifecycle);
    KvpOidStateInitialize(&resources.oid);
    assert(KvpOidConfigureIdentity(&resources.oid, mac, 1500) == NDIS_STATUS_SUCCESS);
    assert(KvpOidSet(&resources.oid, OID_GEN_CURRENT_PACKET_FILTER, &filter, sizeof(filter), &read, &needed) == NDIS_STATUS_SUCCESS);
    assert(KvpDataGateInitialize(&gate, 42, &binding, &resources, &adapter, mac) == NDIS_STATUS_SUCCESS);
    header(request, KVP_IPC_TX_PULL, instance.generation);
    assert(KvpDataBridgeRequestLab(&file, resolve, KVP_IPC_TX_PULL, request, 56, out, sizeof(out), &size, &pause_ready) == NDIS_STATUS_PAUSED);
    assert(KvpLifecycleRestart(&resources.lifecycle) == NDIS_STATUS_SUCCESS);
    assert(KvpDataBridgeRequestLab(&file, resolve, KVP_IPC_TX_PULL, request, 56, out, sizeof(out), &size, &pause_ready) == NDIS_STATUS_NOT_ACCEPTED);
    /* Test-only injection: no production path grants data authorization. */
    gate.authorized = 1;
    assert(KvpNdisQueuePushNbl(resources.tx, &nbl) == NDIS_STATUS_SUCCESS);
    gate.binding.instance[0] ^= 0x80;
    assert(KvpDataBridgeRequestLab(&file, resolve, KVP_IPC_TX_PULL, request, 56, out, sizeof(out), &size, &pause_ready) == NDIS_STATUS_NOT_ACCEPTED);
    gate.binding.instance[0] ^= 0x80;
    request[24] ^= 0x80;
    assert(KvpDataBridgeRequestLab(&file, resolve, KVP_IPC_TX_PULL, request, 56, out, sizeof(out), &size, &pause_ready) == NDIS_STATUS_INVALID_DATA);
    request[24] ^= 0x80; request[40] ^= 0x80;
    assert(KvpDataBridgeRequestLab(&file, resolve, KVP_IPC_TX_PULL, request, 56, out, sizeof(out), &size, &pause_ready) == NDIS_STATUS_INVALID_DATA);
    request[40] ^= 0x80;
    assert(KvpDataBridgeRequestLab(&file, resolve, KVP_IPC_RX_PUSH, request, 56, out, sizeof(out), &size, &pause_ready) == NDIS_STATUS_INVALID_DATA);
    assert(KvpDataBridgeRequestLab(&file, resolve, KVP_IPC_TX_PULL, request, 56, out, 59, &size, &pause_ready) == NDIS_STATUS_BUFFER_TOO_SHORT && size == 60);
    for (i = 0; i < 3; ++i) {
        assert(KvpDataBridgeRequestLab(&file, resolve, KVP_IPC_TX_PULL, request, 56, out, sizeof(out), &size, &pause_ready) == NDIS_STATUS_SUCCESS);
        assert(size == 60 && memcmp(out, frames[i], 60) == 0);
    }
    assert(KvpNdisQueuePushNetBuffer(resources.tx, &buffers[0]) == NDIS_STATUS_SUCCESS);
    header(out, KVP_IPC_TX_PULL, instance.generation);
    assert(KvpDataBridgeRequestLab(&file, resolve, KVP_IPC_TX_PULL, out, 56, out, sizeof(out), &size, &pause_ready) == NDIS_STATUS_SUCCESS);
    assert(size == 60 && memcmp(out, frames[0], 60) == 0);
    for (i = 0; i < KVP_NDIS_QUEUE_CAPACITY - 1; ++i) assert(KvpNdisQueuePushNetBuffer(resources.tx, &buffers[0]) == NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePushNbl(resources.tx, &nbl) == NDIS_STATUS_RESOURCES);
    assert(resources.tx->count == KVP_NDIS_QUEUE_CAPACITY - 1);
    KvpNdisQueueClear(resources.tx);
    header(rx_request, KVP_IPC_RX_PUSH, instance.generation); rx_request[48] = 60; memcpy(rx_request + 56, mac, 6);
    assert(pthread_create(&rx, NULL, rx_worker, NULL) == 0);
    assert(pthread_mutex_lock(&lock) == 0); while (!entered) assert(pthread_cond_wait(&cond, &lock) == 0); assert(pthread_mutex_unlock(&lock) == 0);
    assert(KvpLifecyclePause(&resources.lifecycle) == NDIS_STATUS_PENDING);
    assert(pthread_create(&cleanup_thread, NULL, cleanup_worker, NULL) == 0);
    assert(pthread_create(&halt_thread, NULL, halt_worker, NULL) == 0);
    for (;;) {
        int closed, published;
        NdisAcquireSpinLock(&file.lock); closed = file.closed; NdisReleaseSpinLock(&file.lock);
        NdisAcquireSpinLock(&registry.lock); published = instance.published; NdisReleaseSpinLock(&registry.lock);
        if (closed && !published) break;
        sched_yield();
    }
    assert(KvpDataBridgeRequestLab(&file, resolve, KVP_IPC_TX_PULL, request, 56, out, sizeof(out), &size, &pause_ready) == NDIS_STATUS_NOT_ACCEPTED);
    assert(pthread_mutex_lock(&lock) == 0); assert(!cleanup_done && !halt_done); resume_rx = 1;
    assert(pthread_cond_broadcast(&cond) == 0); assert(pthread_mutex_unlock(&lock) == 0);
    assert(pthread_join(rx, NULL) == 0 && rx_result == NDIS_STATUS_SUCCESS && ready == 1);
    assert(pthread_join(cleanup_thread, NULL) == 0); assert(pthread_join(halt_thread, NULL) == 0);
    assert(KvpLifecycleAcknowledgePause(&resources.lifecycle) == NDIS_STATUS_SUCCESS);
    assert(KvpLifecycleHalt(&resources.lifecycle) == NDIS_STATUS_SUCCESS);
    assert(KvpDataGateClose(&gate) == NDIS_STATUS_SUCCESS); KvpDataGateDestroy(&gate);
    KvpFileBindingDestroy(&file); KvpInstanceRegistryDestroy(&registry);
    KvpOidStateDestroy(&resources.oid); KvpLifecycleDestroy(&resources.lifecycle); KvpNdisQueueDestroy(resources.tx);
    puts("LAB_ONLY: bridge TX/RX, refus et pause/cleanup/retrait concurrents avec doublures"); return 0;
}
