/* LAB_ONLY: deterministic ordering with user-space doubles; this is not a
 * Windows IRP or scheduler test. An already admitted synchronous query can
 * complete after CLEANUP; future per-file resources must survive that query. */
#include "../kvp_control_device_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

static PDRIVER_DISPATCH *dispatch;
static DEVICE_OBJECT device;
static FILE_OBJECT file;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int entered_auth, allow_auth;
static UCHAR buffer[16] = {'K','V','Q','1',1,0,0,0};
static IRP caps_irp;

BOOLEAN KvpServiceIrpAllowedLab(PIRP irp)
{
    if (irp->stack.MajorFunction == IRP_MJ_DEVICE_CONTROL) {
        assert(pthread_mutex_lock(&mutex) == 0);
        entered_auth = 1;
        assert(pthread_cond_signal(&cond) == 0);
        while (!allow_auth) assert(pthread_cond_wait(&cond, &mutex) == 0);
        assert(pthread_mutex_unlock(&mutex) == 0);
    }
    return 1;
}
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE driver, NDIS_DEVICE_OBJECT_ATTRIBUTES *a,
                                 PDEVICE_OBJECT *object, NDIS_HANDLE *handle)
{
    assert(driver && a && object && handle);
    dispatch = a->MajorFunctions; *object = &device; *handle = &device;
    return NDIS_STATUS_SUCCESS;
}
VOID NdisDeregisterDeviceEx(NDIS_HANDLE handle) { assert(handle == &device); }
static void *query(void *unused)
{
    (void)unused;
    assert(dispatch[IRP_MJ_DEVICE_CONTROL](&device, &caps_irp) == STATUS_SUCCESS);
    return NULL;
}
int main(void)
{
    static KVP_CONTROL_DEVICE_LAB control;
    IRP create_irp = {0}, cleanup_irp = {0}, after_irp = {0};
    pthread_t thread;
    assert(KvpControlRegisterLab(&device, &control) == NDIS_STATUS_SUCCESS);
    create_irp.stack.MajorFunction = IRP_MJ_CREATE;
    create_irp.stack.FileObject = &file;
    assert(dispatch[IRP_MJ_CREATE](&device, &create_irp) == STATUS_SUCCESS);
    caps_irp.stack.MajorFunction = IRP_MJ_DEVICE_CONTROL;
    caps_irp.stack.FileObject = &file;
    caps_irp.stack.Parameters.DeviceIoControl.IoControlCode = KVP_IOCTL_CAPS_LAB;
    caps_irp.stack.Parameters.DeviceIoControl.InputBufferLength = 8;
    caps_irp.stack.Parameters.DeviceIoControl.OutputBufferLength = sizeof(buffer);
    caps_irp.AssociatedIrp.SystemBuffer = buffer;
    assert(pthread_create(&thread, NULL, query, NULL) == 0);
    assert(pthread_mutex_lock(&mutex) == 0);
    while (!entered_auth) assert(pthread_cond_wait(&cond, &mutex) == 0);
    assert(pthread_mutex_unlock(&mutex) == 0);
    cleanup_irp.stack.MajorFunction = IRP_MJ_CLEANUP;
    cleanup_irp.stack.FileObject = &file;
    assert(dispatch[IRP_MJ_CLEANUP](&device, &cleanup_irp) == STATUS_SUCCESS);
    assert(file.FsContext == NULL && cleanup_irp.complete == 1);
    assert(pthread_mutex_lock(&mutex) == 0);
    allow_auth = 1;
    assert(pthread_cond_signal(&cond) == 0);
    assert(pthread_mutex_unlock(&mutex) == 0);
    assert(pthread_join(thread, NULL) == 0);
    assert(caps_irp.complete == 1 && caps_irp.IoStatus.Information == 16);
    assert(memcmp(buffer, "KVC1\1\0\0\0\0\0\0\0\0\0\0", 16) == 0);
    after_irp.stack.MajorFunction = IRP_MJ_DEVICE_CONTROL;
    after_irp.stack.FileObject = &file;
    after_irp.stack.Parameters.DeviceIoControl.IoControlCode = KVP_IOCTL_CAPS_LAB;
    assert(dispatch[IRP_MJ_DEVICE_CONTROL](&device, &after_irp) == STATUS_ACCESS_DENIED);
    KvpControlDeregisterLab(&control);
    puts("LAB_ONLY: CLEANUP returned while prior synchronous caps query remained active; later query denied");
    return 0;
}
