/* LAB_ONLY: fake RX bridge, fake IRPs and NDIS. Each child injects a callback
 * that waits for a control/retrait thread while RX still owns its reservation.
 * This does not establish that Windows produces these dependencies. */
#define main KvpEarlierPreflightMain
#include "adversarial_data_preflight_test.c"
#undef main
#include "kvp_data_bridge_contract_lab.h"
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
static int scenario;
static volatile sig_atomic_t cycle_observed;
static void deadline(int sig) { (void)sig; _exit(cycle_observed ? 90 : 91); }
static void *nested_worker(void *unused)
{
    UCHAR revoke[24]={0}; (void)unused;
    if(scenario==1) (void)issue(&file,IRP_MJ_CLEANUP,0,NULL,0,0,1);
    else if(scenario==2) {
        memcpy(revoke,"KVX1",4); revoke[4]=1; revoke[8]=3;
        (void)issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,revoke,24,0,1);
    } else (void)KvpInstanceWithdrawAndDrain(&registry,&instance);
    return NULL;
}
NDIS_STATUS KvpDataBridgeRequestLab(KVP_FILE_BINDING_LAB *bound,
    KVP_DATA_GATE_RESOLVER_LAB resolver,UCHAR operation,const UCHAR *input,
    ULONG input_length,UCHAR *output,ULONG output_capacity,ULONG *output_length,int *pause_ready)
{
    pthread_t nested; TEST_FILE *context=(TEST_FILE *)file.FsContext;
    assert(bound && resolver && input && output && output_length && pause_ready && context);
    assert(operation==2 && input_length==116 && output_capacity==0);
    assert(resolver((PVOID)bound)==NULL); /* fake callback deliberately replaces closed path */
    assert(pthread_create(&nested,NULL,nested_worker,NULL)==0);
    for(;;) {
        int observed=0;
        if(scenario==1) {
            NdisAcquireSpinLock(&context->binding.lock); observed=context->binding.closed; NdisReleaseSpinLock(&context->binding.lock);
        } else if(scenario==2) {
            NdisAcquireSpinLock(&context->session.lock); observed=context->session.drain_started; NdisReleaseSpinLock(&context->session.lock);
        } else {
            NdisAcquireSpinLock(&registry.lock); observed=!instance.published; NdisReleaseSpinLock(&registry.lock);
        }
        if(observed) break;
        sched_yield();
    }
    /* The nested thread has reached its drain while this callback keeps the
     * operation/reference. Waiting for that thread creates the cycle. */
    cycle_observed=1;
    assert(pthread_join(nested,NULL)==0);
    *output_length=0; *pause_ready=0; return NDIS_STATUS_NOT_ACCEPTED;
}
static void exercise(int which)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},b[116]; int adapter;
    scenario=which; signal(SIGALRM,deadline); alarm(2);
    assert(KvpInstanceRegistryInitialize(&registry,10)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry,&instance,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterWithRegistryLab(&device,&control,&registry)==NDIS_STATUS_SUCCESS);
    assert(issue(&file,IRP_MJ_CREATE,0,NULL,0,0,1)==STATUS_SUCCESS);
    memset(b,0,sizeof(b)); memcpy(b,"KVB1",4); b[4]=1; write64(b+8,42); write64(b+16,instance.generation);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,b,24,0,1)==STATUS_SUCCESS);
    memset(b,0,sizeof(b)); memcpy(b,"KVA1",4); b[4]=1; write64(b+8,42); write64(b+16,instance.generation);
    b[24]=1; b[40]=2; b[45]=1; b[48]=2; b[64]=3; write64(b+80,10000000);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,b,88,16,1)==STATUS_SUCCESS);
    tx(b); b[5]=2; b[48]=60;
    (void)issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,1);
    _exit(0);
}
int main(void)
{
    int which,status; pid_t child;
    for(which=1;which<=3;++which) {
        child=fork(); assert(child>=0);
        if(child==0) exercise(which);
        assert(waitpid(child,&status,0)==child && WIFEXITED(status));
        /* 90: the injected dependency reached its drain and then blocked;
         * 0: it returned. Any other exit means this harness did not establish
         * the advertised scheduling point. */
        assert(WEXITSTATUS(status)==90 || WEXITSTATUS(status)==0);
        printf("LAB_ONLY: attente inter-thread injectee %s : %s\n",
               which==1 ? "CLEANUP" : which==2 ? "KVX1" : "retrait PnP",
               WEXITSTATUS(status)==90 ? "cycle observe" : "terminee");
    }
    return 0;
}
