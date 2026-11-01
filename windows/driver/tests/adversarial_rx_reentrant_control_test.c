/* LAB_ONLY counterexample: fake RX bridge invokes a fake reentrant callback.
 * Production resolver is closed. No claim is made that NDIS/IO manager can
 * actually cause this same-thread callback sequence. */
#define main KvpEarlierPreflightMain
#include "adversarial_data_preflight_test.c"
#undef main
#include "kvp_data_bridge_contract_lab.h"
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
static int scenario;
static volatile sig_atomic_t nested_entered;
static void deadline(int sig) { (void)sig; _exit(nested_entered ? 90 : 91); }
NDIS_STATUS KvpDataBridgeRequestLab(KVP_FILE_BINDING_LAB *bound,
    KVP_DATA_GATE_RESOLVER_LAB resolver,UCHAR operation,const UCHAR *input,
    ULONG input_length,UCHAR *output,ULONG output_capacity,ULONG *output_length,int *pause_ready)
{
    UCHAR revoke[24]={0};
    assert(bound && resolver && input && output && output_length && pause_ready);
    assert(operation==2 && input_length==116 && output_capacity==0);
    assert(resolver((PVOID)bound)==NULL); /* bridge is replaced solely for test */
    nested_entered=1;
    if(scenario==1) {
        /* Hypothetical indication synchronously calls CLEANUP on its own file. */
        (void)issue(&file,IRP_MJ_CLEANUP,0,NULL,0,0,1);
    } else {
        /* Hypothetical callback synchronously requests KVX1 on the same file. */
        memcpy(revoke,"KVX1",4); revoke[4]=1; revoke[8]=3;
        (void)issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,revoke,24,0,1);
    }
    *output_length=0; *pause_ready=0; return NDIS_STATUS_NOT_ACCEPTED;
}
static void exercise(int which)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},b[116]; int adapter;
    scenario=which; signal(SIGALRM,deadline); alarm(1);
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
    int scenario_number,status; pid_t child;
    for(scenario_number=1;scenario_number<=2;++scenario_number) {
        child=fork(); assert(child>=0);
        if(child==0) exercise(scenario_number);
        assert(waitpid(child,&status,0)==child && WIFEXITED(status));
        assert(WEXITSTATUS(status)==90 || WEXITSTATUS(status)==0);
        if(WEXITSTATUS(status)==90)
            printf("LAB_ONLY: %s reentrant fictif bloque la pile RX\n",scenario_number==1 ? "CLEANUP" : "KVX1");
        else printf("LAB_ONLY: %s reentrant fictif termine\n",scenario_number==1 ? "CLEANUP" : "KVX1");
    }
    return 0;
}
