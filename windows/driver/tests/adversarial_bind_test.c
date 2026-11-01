/* LAB_ONLY: fake IRPs and pthread synchronization. No Windows security token,
 * I/O manager, NDIS runtime or real PnP callback is exercised here. */
#include "kvp_control_device_lab.h"
#include "kvp_file_binding_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { EX_RUNDOWN_REF dispatches; KVP_FILE_BINDING_LAB binding; } TEST_FILE;
static KVP_CONTROL_DEVICE_LAB control;
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB instance, replacement;
static DEVICE_OBJECT device;
static PDRIVER_DISPATCH *dispatch;
static FILE_OBJECT racing_file;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int block_auth, auth_entered, resume_auth, cleanup_done, close_done;
static atomic_int allocations, frees;
static atomic_int start_competition;
static ULONG64 race_generation;
typedef struct { FILE_OBJECT file; ULONG64 generation; NTSTATUS status; } COMPETITOR;

void *KvpTestAllocate(size_t size) { void *p = calloc(1, size); if (p) atomic_fetch_add(&allocations, 1); return p; }
void KvpTestFree(void *p) { atomic_fetch_add(&frees, 1); free(p); }
void KvpTestComplete(PIRP irp) { ++irp->complete; }
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp)
{
    /* 1 simulates a verified service request; 2 simulates a request on a
     * different thread or from a duplicated handle held by another caller. */
    if (irp->stack.MajorFunction == IRP_MJ_DEVICE_CONTROL &&
        irp->stack.Parameters.DeviceIoControl.IoControlCode == KVP_IOCTL_BIND_LAB) {
        assert(pthread_mutex_lock(&lock) == 0);
        if (block_auth) {
            auth_entered = 1;
            assert(pthread_cond_broadcast(&cond) == 0);
            while (!resume_auth) assert(pthread_cond_wait(&cond, &lock) == 0);
        }
        assert(pthread_mutex_unlock(&lock) == 0);
    }
    return (BOOLEAN)(irp->RequestorMode == 1);
}
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE driver, NDIS_DEVICE_OBJECT_ATTRIBUTES *attributes,
    PDEVICE_OBJECT *object, NDIS_HANDLE *handle)
{
    assert(driver && attributes && attributes->MajorFunctions);
    dispatch = attributes->MajorFunctions; *object = &device; *handle = &device;
    return NDIS_STATUS_SUCCESS;
}
VOID NdisDeregisterDeviceEx(NDIS_HANDLE handle) { assert(handle == &device); }
static void write64(UCHAR *p, ULONG64 value)
{
    unsigned i;
    for (i = 0; i < 8; ++i) p[i] = (UCHAR)(value >> (8 * i));
}
static void message(UCHAR p[24], const char *magic, ULONG64 luid, ULONG64 generation)
{
    memset(p, 0, 24); memcpy(p, magic, 4); p[4] = 1;
    write64(p + 8, luid); write64(p + 16, generation);
}
static NTSTATUS issue(FILE_OBJECT *file, int major, ULONG code, UCHAR *buffer,
    ULONG in_size, ULONG out_size, int mode, ULONG *information)
{
    IRP irp = {0}; NTSTATUS status;
    irp.stack.MajorFunction = (unsigned char)major;
    irp.stack.FileObject = file;
    irp.stack.Parameters.DeviceIoControl.IoControlCode = code;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength = in_size;
    irp.stack.Parameters.DeviceIoControl.OutputBufferLength = out_size;
    irp.AssociatedIrp.SystemBuffer = buffer; irp.RequestorMode = mode;
    irp.IoStatus.Information = 999;
    status = dispatch[major](&device, &irp);
    assert(irp.complete == 1 && irp.IoStatus.Status == status);
    if (status != STATUS_SUCCESS || major != IRP_MJ_DEVICE_CONTROL) assert(irp.IoStatus.Information == 0);
    if (information) *information = irp.IoStatus.Information;
    return status;
}
static void create(FILE_OBJECT *file) { assert(issue(file, IRP_MJ_CREATE, 0, NULL, 0, 0, 1, NULL) == STATUS_SUCCESS); }
static void cleanup(FILE_OBJECT *file)
{
    assert(issue(file, IRP_MJ_CLEANUP, 0, NULL, 0, 0, 1, NULL) == STATUS_SUCCESS);
    assert(issue(file, IRP_MJ_CLOSE, 0, NULL, 0, 0, 1, NULL) == STATUS_SUCCESS);
    assert(!file->FsContext);
}
static void *racing_bind(void *unused)
{
    UCHAR buffer[24]; (void)unused;
    message(buffer, "KVB1", 42, race_generation);
    assert(issue(&racing_file, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_BIND_LAB,
                 buffer, 24, 0, 1, NULL) == STATUS_ACCESS_DENIED);
    return NULL;
}
static void *racing_cleanup(void *unused)
{
    (void)unused;
    assert(issue(&racing_file, IRP_MJ_CLEANUP, 0, NULL, 0, 0, 1, NULL) == STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock) == 0); cleanup_done = 1;
    assert(pthread_cond_broadcast(&cond) == 0); assert(pthread_mutex_unlock(&lock) == 0); return NULL;
}
static void *racing_close(void *unused)
{
    (void)unused;
    assert(issue(&racing_file, IRP_MJ_CLOSE, 0, NULL, 0, 0, 1, NULL) == STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock) == 0); close_done = 1;
    assert(pthread_cond_broadcast(&cond) == 0); assert(pthread_mutex_unlock(&lock) == 0); return NULL;
}
static void *compete(void *argument)
{
    COMPETITOR *competitor = (COMPETITOR *)argument;
    UCHAR buffer[24];
    message(buffer, "KVB1", 42, competitor->generation);
    while (!atomic_load(&start_competition)) sched_yield();
    competitor->status = issue(&competitor->file, IRP_MJ_DEVICE_CONTROL,
                               KVP_IOCTL_BIND_LAB, buffer, 24, 0, 1, NULL);
    return NULL;
}
int main(void)
{
    FILE_OBJECT one = {0}, two = {0}, stale = {0}, wrong_luid = {0};
    COMPETITOR competitors[8] = {0}; pthread_t competitor_threads[8];
    UCHAR buffer[24], expected[24]; ULONG info; ULONG64 old_generation;
    int adapter, adapter2, winners = 0; unsigned i; pthread_t bind_thread, clean_thread, close_thread;
    TEST_FILE *context;
    assert(KvpInstanceRegistryInitialize(&registry, 0x1000) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance); KvpInstanceEntryInitialize(&replacement);
    assert(KvpInstancePublish(&registry, &instance, 42, &adapter) == NDIS_STATUS_SUCCESS);
    old_generation = instance.generation;
    assert(KvpControlRegisterWithRegistryLab(&device, &control, &registry) == NDIS_STATUS_SUCCESS);
    create(&one); create(&two);
    message(buffer, "KVI1", 42, 0);
    assert(issue(&one, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_INSTANCE_QUERY_LAB, buffer, 16, 24, 2, NULL) == STATUS_ACCESS_DENIED);
    assert(issue(&one, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_INSTANCE_QUERY_LAB, buffer, 16, 24, 1, &info) == STATUS_SUCCESS && info == 24);
    message(expected, "KVO1", 42, old_generation); assert(memcmp(buffer, expected, 24) == 0);
    message(buffer, "KVB1", 42, old_generation);
    assert(issue(&one, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_BIND_LAB, buffer, 24, 0, 2, NULL) == STATUS_ACCESS_DENIED);
    for (i = 0; i < 8; ++i) {
        buffer[i] ^= 0x80;
        assert(issue(&one, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_BIND_LAB, buffer, 24, 0, 1, NULL) == STATUS_INVALID_PARAMETER);
        buffer[i] ^= 0x80;
    }
    assert(issue(&one, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_BIND_LAB, buffer, 23, 0, 1, NULL) == STATUS_INVALID_PARAMETER);
    assert(issue(&one, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_BIND_LAB, buffer, 24, 1, 1, NULL) == STATUS_INVALID_PARAMETER);
    assert(issue(&one, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_BIND_LAB, buffer, 24, 0, 1, &info) == STATUS_SUCCESS && info == 0);
    assert(issue(&two, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_BIND_LAB, buffer, 24, 0, 1, NULL) == STATUS_ACCESS_DENIED);
    assert(issue(&one, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_TX_PULL_LAB, buffer, 24, 24, 1, NULL) == STATUS_ACCESS_DENIED);
    assert(issue(&one, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_RX_PUSH_LAB, buffer, 24, 0, 1, NULL) == STATUS_ACCESS_DENIED);
    cleanup(&one); cleanup(&two);
    create(&wrong_luid); message(buffer, "KVB1", 43, old_generation);
    assert(issue(&wrong_luid, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_BIND_LAB, buffer, 24, 0, 1, NULL) == STATUS_ACCESS_DENIED);
    cleanup(&wrong_luid);
    for (i = 0; i < 8; ++i) {
        create(&competitors[i].file); competitors[i].generation = old_generation;
        assert(pthread_create(&competitor_threads[i], NULL, compete, &competitors[i]) == 0);
    }
    atomic_store(&start_competition, 1);
    for (i = 0; i < 8; ++i) {
        assert(pthread_join(competitor_threads[i], NULL) == 0);
        assert(competitors[i].status == STATUS_SUCCESS || competitors[i].status == STATUS_ACCESS_DENIED);
        if (competitors[i].status == STATUS_SUCCESS) ++winners;
    }
    assert(winners == 1);
    for (i = 0; i < 8; ++i) cleanup(&competitors[i].file);
    assert(KvpInstanceWithdrawAndDrain(&registry, &instance) == NDIS_STATUS_SUCCESS);
    assert(KvpInstancePublish(&registry, &replacement, 42, &adapter2) == NDIS_STATUS_SUCCESS);
    create(&stale); message(buffer, "KVB1", 42, old_generation);
    assert(issue(&stale, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_BIND_LAB, buffer, 24, 0, 1, NULL) == STATUS_ACCESS_DENIED);
    cleanup(&stale);

    /* Block an in-flight BIND before its claim, start CLEANUP then CLOSE,
     * withdraw the instance, and release the request only after detachment. */
    create(&racing_file); context = (TEST_FILE *)racing_file.FsContext;
    race_generation = replacement.generation; block_auth = 1;
    assert(pthread_create(&bind_thread, NULL, racing_bind, NULL) == 0);
    assert(pthread_mutex_lock(&lock) == 0);
    while (!auth_entered) assert(pthread_cond_wait(&cond, &lock) == 0);
    assert(pthread_mutex_unlock(&lock) == 0);
    assert(pthread_create(&clean_thread, NULL, racing_cleanup, NULL) == 0);
    for (;;) { int closed; NdisAcquireSpinLock(&context->binding.lock); closed = context->binding.closed; NdisReleaseSpinLock(&context->binding.lock); if (closed) break; sched_yield(); }
    assert(pthread_create(&close_thread, NULL, racing_close, NULL) == 0);
    for (;;) { int detached; NdisAcquireSpinLock(&control.file_lock); detached = racing_file.FsContext == NULL; NdisReleaseSpinLock(&control.file_lock); if (detached) break; sched_yield(); }
    assert(KvpInstanceWithdrawAndDrain(&registry, &replacement) == NDIS_STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock) == 0);
    assert(!cleanup_done && !close_done); resume_auth = 1;
    assert(pthread_cond_broadcast(&cond) == 0); assert(pthread_mutex_unlock(&lock) == 0);
    assert(pthread_join(bind_thread, NULL) == 0); assert(pthread_join(clean_thread, NULL) == 0);
    assert(pthread_join(close_thread, NULL) == 0);
    assert(cleanup_done && close_done && atomic_load(&allocations) == atomic_load(&frees));
    KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: refus BIND, generation perimee et course cleanup/close/retrait avec doublures");
    return 0;
}
