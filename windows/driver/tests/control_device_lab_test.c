#include "../kvp_control_device_lab.h"
#include "../kvp_file_binding_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
static PDRIVER_DISPATCH *dispatch;
static int registrations, deregistrations, service_allowed, requestor_mode = 1;
static DEVICE_OBJECT fake;
static FILE_OBJECT file;
static UCHAR caps[17] = {'K','V','Q','1',1,0,0,0};
static int fail_allocate, allocations, frees, block_caps, caps_entered, release_caps;
static int cleanup_done, close_done;
static pthread_mutex_t sync_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t sync_cond = PTHREAD_COND_INITIALIZER;
typedef struct { EX_RUNDOWN_REF dispatches; KVP_FILE_BINDING_LAB binding; } TEST_FILE_CONTEXT;

void *KvpTestAllocate(size_t size) { if (fail_allocate) return NULL; ++allocations; return calloc(1, size); }
void KvpTestFree(void *p) { ++frees; free(p); }
void KvpTestComplete(PIRP irp) { ++irp->complete; }

BOOLEAN KvpServiceIrpAllowedLab(PIRP irp)
{
    if (irp->stack.MajorFunction == IRP_MJ_DEVICE_CONTROL) {
        pthread_mutex_lock(&sync_lock);
        if (block_caps) {
            caps_entered = 1; pthread_cond_broadcast(&sync_cond);
            while (!release_caps) pthread_cond_wait(&sync_cond, &sync_lock);
        }
        pthread_mutex_unlock(&sync_lock);
    }
    return (BOOLEAN)(service_allowed && irp->RequestorMode == 1);
}
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE driver, NDIS_DEVICE_OBJECT_ATTRIBUTES *a,
                                  PDEVICE_OBJECT *object, NDIS_HANDLE *handle)
{
    assert(driver && a->DeviceName && a->SymbolicName && a->DefaultSDDLString);
    assert(wcscmp(a->DefaultSDDLString->Buffer, L"D:P(A;;GA;;;SY)") == 0);
    assert(a->MajorFunctions[IRP_MJ_MAXIMUM_FUNCTION] == NULL);
    dispatch = a->MajorFunctions; *object = &fake; *handle = &fake; ++registrations;
    return NDIS_STATUS_SUCCESS;
}
VOID NdisDeregisterDeviceEx(NDIS_HANDLE handle) { assert(handle == &fake); ++deregistrations; }
static int issue(int major, ULONG code)
{
    IRP irp = {0};
    int status;
    irp.stack.MajorFunction = (unsigned char)major;
    irp.stack.FileObject = &file;
    irp.stack.Parameters.DeviceIoControl.IoControlCode = code;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength = 8;
    irp.stack.Parameters.DeviceIoControl.OutputBufferLength = 16;
    irp.AssociatedIrp.SystemBuffer = caps;
    irp.RequestorMode = requestor_mode;
    irp.IoStatus.Information = 10;
    status = dispatch[major](&fake, &irp);
    assert(irp.IoStatus.Status == status && irp.complete == 1);
    assert(irp.IoStatus.Information == (status == STATUS_SUCCESS &&
           major == IRP_MJ_DEVICE_CONTROL ? 16u : 0u));
    return status;
}
static void *caps_thread(void *unused)
{
    (void)unused; assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_CAPS_LAB) == STATUS_SUCCESS); return NULL;
}
static void *cleanup_thread(void *unused)
{
    (void)unused; assert(issue(IRP_MJ_CLEANUP, 0) == STATUS_SUCCESS);
    pthread_mutex_lock(&sync_lock); cleanup_done=1; pthread_cond_broadcast(&sync_cond); pthread_mutex_unlock(&sync_lock); return NULL;
}
static void *close_thread(void *unused)
{
    (void)unused; assert(issue(IRP_MJ_CLOSE, 0) == STATUS_SUCCESS);
    pthread_mutex_lock(&sync_lock); close_done=1; pthread_cond_broadcast(&sync_cond); pthread_mutex_unlock(&sync_lock); return NULL;
}
int main(void)
{
    static KVP_CONTROL_DEVICE_LAB control;
    pthread_t cap_thread, clean_thread, closing_thread;
    TEST_FILE_CONTEXT *context;
    assert(KvpControlRegisterLab(NULL, &control) == NDIS_STATUS_INVALID_DATA);
    assert(KvpControlRegisterLab(&fake, &control) == NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterLab(&fake, &control) == NDIS_STATUS_INVALID_DATA);
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_CAPS_LAB) == STATUS_ACCESS_DENIED);
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_ACCESS_DENIED);
    assert(file.FsContext == NULL);
    service_allowed = 1; requestor_mode = 0;
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_ACCESS_DENIED);
    requestor_mode = 1;
    file.FileName.Length = 2;
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_ACCESS_DENIED);
    file.FileName.Length = 0;
    fail_allocate=1;
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_INSUFFICIENT_RESOURCES && file.FsContext == NULL);
    fail_allocate=0;
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_SUCCESS);
    assert(file.FsContext != NULL && file.FsContext != &control);
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_ACCESS_DENIED);
    service_allowed = 0; /* duplicated handle in a different caller */
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_CAPS_LAB) == STATUS_ACCESS_DENIED);
    service_allowed = 1;
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_CAPS_LAB) == STATUS_SUCCESS);
    assert(memcmp(caps,"KVC1\1\0\0\0\0\0\0\0\0\0\0\0",16) == 0);
    memcpy(caps,"KVQ1\1\0\0\0",8);
    caps[0] = 'X';
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_CAPS_LAB) == STATUS_INVALID_PARAMETER);
    caps[0] = 'K';
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_TX_PULL_LAB) == STATUS_ACCESS_DENIED);
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_RX_PUSH_LAB) == STATUS_ACCESS_DENIED);
    assert(issue(IRP_MJ_DEVICE_CONTROL, 0) == STATUS_INVALID_DEVICE_REQUEST);
    assert(issue(IRP_MJ_CLEANUP, 0) == STATUS_SUCCESS);
    assert(file.FsContext != NULL);
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_CAPS_LAB) == STATUS_ACCESS_DENIED);
    assert(issue(IRP_MJ_CLOSE, 0) == STATUS_SUCCESS);
    assert(file.FsContext == NULL);
    assert(allocations == frees);
    assert(issue(IRP_MJ_CLOSE, 0) == STATUS_SUCCESS);
    /* Hold an authorized request inside its handler. CLEANUP must drain it;
     * CLOSE must wait for CLEANUP and the handler before freeing FsContext. */
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_SUCCESS);
    context = (TEST_FILE_CONTEXT *)file.FsContext;
    block_caps=1;
    assert(pthread_create(&cap_thread, NULL, caps_thread, NULL) == 0);
    pthread_mutex_lock(&sync_lock); while (!caps_entered) pthread_cond_wait(&sync_cond, &sync_lock); pthread_mutex_unlock(&sync_lock);
    assert(pthread_create(&clean_thread, NULL, cleanup_thread, NULL) == 0);
    for (;;) {
        int closed;
        NdisAcquireSpinLock(&context->binding.lock); closed=context->binding.closed; NdisReleaseSpinLock(&context->binding.lock);
        if (closed) break;
        sched_yield();
    }
    assert(pthread_create(&closing_thread, NULL, close_thread, NULL) == 0);
    for (;;) {
        int detached;
        NdisAcquireSpinLock(&control.file_lock); detached=file.FsContext == NULL; NdisReleaseSpinLock(&control.file_lock);
        if (detached) break;
        sched_yield();
    }
    pthread_mutex_lock(&sync_lock);
    assert(!cleanup_done && !close_done);
    release_caps=1; pthread_cond_broadcast(&sync_cond); pthread_mutex_unlock(&sync_lock);
    assert(pthread_join(cap_thread, NULL) == 0);
    assert(pthread_join(clean_thread, NULL) == 0);
    assert(pthread_join(closing_thread, NULL) == 0);
    assert(cleanup_done && close_done && allocations == frees);
    assert(control.dispatches.active == 0);
    KvpControlDeregisterLab(&control); KvpControlDeregisterLab(&control);
    assert(registrations == 1 && deregistrations == 1);
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_DELETE_PENDING);
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_CAPS_LAB) == STATUS_DELETE_PENDING);
    assert(issue(IRP_MJ_CLOSE, 0) == STATUS_SUCCESS);
    assert(KvpControlRegisterLab(&fake, &control) == NDIS_STATUS_INVALID_DATA);
    puts("OK: service-only caps, per-request check, closed data and teardown with stubs");
    return 0;
}
