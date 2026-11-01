/* LAB_ONLY: actual control/session code with fake IRPs, queue and NDIS.
 * A stale-frame result is an explicit test failure, not a live driver exploit. */
#include "kvp_control_device_lab.h"
#include "kvp_file_binding_lab.h"
#include "kvp_session_state_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct { EX_RUNDOWN_REF dispatches; KVP_FILE_BINDING_LAB binding; KVP_SESSION_STATE_LAB session; } TEST_FILE;
static KVP_CONTROL_DEVICE_LAB control;
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB instance;
static DEVICE_OBJECT device;
static PDRIVER_DISPATCH *dispatch;
static FILE_OBJECT file_a;
static atomic_int queued,allocations,frees,fail_allocation;

static atomic_uint_fast64_t fake_ticks=100;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond=PTHREAD_COND_INITIALIZER;
static int publish_entered,resume_publish;
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return atomic_load(&fake_ticks); }
struct _KVP_NDIS_QUEUE;
void KvpNdisQueueClear(struct _KVP_NDIS_QUEUE *q) { (void)q; atomic_store(&queued,0); }
/* Candidate-only stand-in: verifies a short instance reference is held and
 * simulates the adapter queue purge, but does not emulate an NDIS adapter. */
NDIS_STATUS KvpAdapterCandidatePurge(KVP_INSTANCE_ENTRY_LAB *entry)
{ assert(entry==&instance); atomic_store(&queued,0); return NDIS_STATUS_SUCCESS; }
NDIS_STATUS __real_KvpDataCandidatePublish(KVP_SESSION_STATE_LAB *state);
NDIS_STATUS __wrap_KvpDataCandidatePublish(KVP_SESSION_STATE_LAB *state)
{
 assert(pthread_mutex_lock(&lock)==0); publish_entered=1;
 assert(pthread_cond_broadcast(&cond)==0);
 while(!resume_publish) assert(pthread_cond_wait(&cond,&lock)==0);
 assert(pthread_mutex_unlock(&lock)==0);
 return __real_KvpDataCandidatePublish(state);
}
void *KvpTestAllocate(size_t n) { void *p; if(atomic_exchange(&fail_allocation,0)) return NULL; p=calloc(1,n); if(p) atomic_fetch_add(&allocations,1); return p; }
void KvpTestFree(void *p) { atomic_fetch_add(&frees,1); free(p); }
void KvpTestComplete(PIRP irp) { ++irp->complete; }
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp) { return (BOOLEAN)(irp->RequestorMode==1); }
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE h,NDIS_DEVICE_OBJECT_ATTRIBUTES *a,PDEVICE_OBJECT *o,NDIS_HANDLE *r)
{ assert(h && a); dispatch=a->MajorFunctions; *o=&device; *r=&device; return NDIS_STATUS_SUCCESS; }
VOID NdisDeregisterDeviceEx(NDIS_HANDLE h) { assert(h==&device); }
static void write64(UCHAR *p,ULONG64 n) { int i; for(i=0;i<8;++i) p[i]=(UCHAR)(n>>(8*i)); }
static int issue(FILE_OBJECT *f,int major,ULONG code,UCHAR *b,ULONG in,ULONG out)
{
    IRP irp={0}; int status; irp.stack.MajorFunction=(UCHAR)major; irp.stack.FileObject=f;
    irp.stack.Parameters.DeviceIoControl.IoControlCode=code;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength=in; irp.stack.Parameters.DeviceIoControl.OutputBufferLength=out;
    irp.AssociatedIrp.SystemBuffer=b; irp.RequestorMode=1;
    status=dispatch[major](&device,&irp); assert(irp.complete==1 && irp.IoStatus.Status==status); return status;
}
static void create_bind(FILE_OBJECT *f) {
 UCHAR b[24]={0}; assert(issue(f,IRP_MJ_CREATE,0,NULL,0,0)==STATUS_SUCCESS);
 memcpy(b,"KVB1",4); b[4]=1; write64(b+8,42); write64(b+16,instance.generation);
 assert(issue(f,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,b,24,0)==STATUS_SUCCESS);
}
static void *activate_thread(void *p) {
 UCHAR b[88]={0}; int *result=p; memcpy(b,"KVA1",4); b[4]=1; write64(b+8,42); write64(b+16,instance.generation);
 b[24]=1; b[40]=2; b[45]=1; b[48]=2; b[64]=3; write64(b+80,10000000);
 *result=issue(&file_a,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,b,88,16); return NULL;
}
int main(void) {
 UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},b[24]; FILE_OBJECT next={0}; TEST_FILE *context;
 pthread_t thread; int adapter,result=-1,scenario;
 assert(KvpInstanceRegistryInitialize(&registry,10)==NDIS_STATUS_SUCCESS); KvpInstanceEntryInitialize(&instance);
 assert(KvpInstancePublishWithIdentity(&registry,&instance,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
 assert(KvpDataCandidateResumeByInstance(&instance)==NDIS_STATUS_SUCCESS);
 assert(KvpControlRegisterWithRegistryLab(&device,&control,&registry)==NDIS_STATUS_SUCCESS);
 for(scenario=0;scenario<2;++scenario) {
  memset(&file_a,0,sizeof(file_a)); memset(&next,0,sizeof(next));
  publish_entered=0; resume_publish=0; result=-1;
  create_bind(&file_a); context=(TEST_FILE *)file_a.FsContext;
  assert(pthread_create(&thread,NULL,activate_thread,&result)==0);
  assert(pthread_mutex_lock(&lock)==0); while(!publish_entered) assert(pthread_cond_wait(&cond,&lock)==0); assert(pthread_mutex_unlock(&lock)==0);
  assert(instance.claimant!=&context->binding && instance.candidate_session==NULL);
  if(scenario==0) KvpDataCandidateStopByInstance(&instance); /* simulated Pause */
  else assert(KvpSessionStateRevoke(&context->session)==NDIS_STATUS_SUCCESS);
  assert(pthread_mutex_lock(&lock)==0); resume_publish=1; assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0);
  assert(pthread_join(thread,NULL)==0); assert(result==STATUS_ACCESS_DENIED);
  assert(issue(&file_a,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
  assert(issue(&file_a,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
  if(scenario==0) assert(KvpDataCandidateResumeByInstance(&instance)==NDIS_STATUS_SUCCESS);
  create_bind(&next); assert(issue(&next,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
  assert(issue(&next,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
 }
 /* Allocation of the owner fails before activation. The bound file retains
  * its claim until cleanup; a different file cannot bind during that time. */
 memset(&file_a,0,sizeof(file_a)); memset(&next,0,sizeof(next)); create_bind(&file_a);
 atomic_store(&fail_allocation,1); result=-1; activate_thread(&result); assert(result==STATUS_ACCESS_DENIED);
 assert(issue(&next,IRP_MJ_CREATE,0,NULL,0,0)==STATUS_SUCCESS);
 memset(b,0,sizeof(b)); memcpy(b,"KVB1",4); b[4]=1; write64(b+8,42); write64(b+16,instance.generation);
 assert(issue(&next,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,b,24,0)==STATUS_ACCESS_DENIED);
 assert(issue(&next,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS && issue(&next,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
 assert(issue(&file_a,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS && issue(&file_a,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
 memset(&next,0,sizeof(next)); create_bind(&next);
 assert(issue(&next,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS && issue(&next,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
 memset(b,0,sizeof(b)); assert(atomic_load(&allocations)==atomic_load(&frees));
 assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
 KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
 puts("LAB_ONLY: Stop/Revoke avant Publish refusent KVA1, nettoyage et BIND suivants simules"); return 0;
}
