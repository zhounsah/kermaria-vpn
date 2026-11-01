/* LAB_ONLY: adversarial dispatch ordering with fake NDIS. This does not
 * establish that Windows invokes CLOSE after NdisDeregisterDeviceEx starts. */
#include "kvp_control_device_lab.h"
#include "kvp_file_binding_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct { EX_RUNDOWN_REF dispatches; KVP_FILE_BINDING_LAB binding; } TEST_FILE_PREFIX;
static PDRIVER_DISPATCH *dispatch;
static DEVICE_OBJECT device;
static FILE_OBJECT file;
static KVP_CONTROL_DEVICE_LAB control;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int deregister_entered, allow_deregister;
static atomic_int cleanup_done, close_done, deregister_done, allocations, frees;
static IRP cleanup_irp, close_irp;
void *KvpTestAllocate(size_t size) { void *p = calloc(1,size); if (p) atomic_fetch_add(&allocations,1); return p; }
void KvpTestFree(void *p) { atomic_fetch_add(&frees,1); free(p); }
void KvpTestComplete(PIRP irp) { ++irp->complete; }
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp) { (void)irp; return TRUE; }
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE driver, NDIS_DEVICE_OBJECT_ATTRIBUTES *attributes,
    PDEVICE_OBJECT *object, NDIS_HANDLE *handle)
{ assert(driver && attributes); dispatch=attributes->MajorFunctions; *object=&device; *handle=&device; return NDIS_STATUS_SUCCESS; }
VOID NdisDeregisterDeviceEx(NDIS_HANDLE handle)
{
    assert(handle==&device);
    assert(pthread_mutex_lock(&mutex)==0); deregister_entered=1;
    assert(pthread_cond_broadcast(&cond)==0);
    while(!allow_deregister) assert(pthread_cond_wait(&cond,&mutex)==0);
    assert(pthread_mutex_unlock(&mutex)==0);
}
static void *deregister_worker(void *unused)
{ (void)unused; KvpControlDeregisterLab(&control); atomic_store(&deregister_done,1); return NULL; }
static void *cleanup_worker(void *unused)
{ (void)unused; assert(dispatch[IRP_MJ_CLEANUP](&device,&cleanup_irp)==STATUS_SUCCESS); atomic_store(&cleanup_done,1); return NULL; }
static void *close_worker(void *unused)
{ (void)unused; assert(dispatch[IRP_MJ_CLOSE](&device,&close_irp)==STATUS_SUCCESS); atomic_store(&close_done,1); return NULL; }
int main(void)
{
    IRP create_irp={0}; TEST_FILE_PREFIX *context; pthread_t deregister, cleanup_thread, close_thread;
    assert(KvpControlRegisterLab(&device,&control)==NDIS_STATUS_SUCCESS);
    create_irp.stack.MajorFunction=IRP_MJ_CREATE; create_irp.stack.FileObject=&file;
    assert(dispatch[IRP_MJ_CREATE](&device,&create_irp)==STATUS_SUCCESS && file.FsContext);
    /* Stall an actual CLEANUP after it has acquired the per-file rundown. */
    context=(TEST_FILE_PREFIX *)file.FsContext;
    NdisAcquireSpinLock(&context->binding.lock);
    cleanup_irp.stack.MajorFunction=IRP_MJ_CLEANUP; cleanup_irp.stack.FileObject=&file;
    close_irp.stack.MajorFunction=IRP_MJ_CLOSE; close_irp.stack.FileObject=&file;
    assert(pthread_create(&deregister,NULL,deregister_worker,NULL)==0);
    assert(pthread_mutex_lock(&mutex)==0);
    while(!deregister_entered) assert(pthread_cond_wait(&cond,&mutex)==0);
    assert(pthread_mutex_unlock(&mutex)==0);
    /* Global rundown is closed before the fake NDIS deregistration starts. */
    assert(!ExAcquireRundownProtection(&control.dispatches));
    assert(pthread_create(&cleanup_thread,NULL,cleanup_worker,NULL)==0);
    for (;;) {
        int active;
        assert(pthread_mutex_lock(&context->dispatches.lock)==0);
        active=context->dispatches.active;
        assert(pthread_mutex_unlock(&context->dispatches.lock)==0);
        if (active) break;
        sched_yield();
    }
    assert(!atomic_load(&cleanup_done));
    assert(pthread_mutex_lock(&mutex)==0); allow_deregister=1;
    assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&mutex)==0);
    assert(pthread_join(deregister,NULL)==0 && atomic_load(&deregister_done));
    /* The unadmitted CLEANUP is still executing, so global rundown did not
     * protect or drain it. Actual NDIS callback ordering is not asserted. */
    assert(!atomic_load(&cleanup_done) && atomic_load(&frees)==0);
    NdisReleaseSpinLock(&context->binding.lock);
    assert(pthread_join(cleanup_thread,NULL)==0 && atomic_load(&cleanup_done));
    /* Model CLOSE only after CLEANUP has returned. */
    assert(pthread_create(&close_thread,NULL,close_worker,NULL)==0);
    assert(pthread_join(close_thread,NULL)==0 && atomic_load(&close_done));
    assert(cleanup_irp.complete==1 && close_irp.complete==1 && atomic_load(&allocations)==1 && atomic_load(&frees)==1);
    puts("LAB_ONLY: CLEANUP fictif non admis survit au drainage global; ordre NDIS reel non etabli");
    return 0;
}
