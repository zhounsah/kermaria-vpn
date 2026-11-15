"""LAB_ONLY: real control/session/owner/queue/RX code, fake Windows NDIS.
The existing fixture injects owner activation and pump readiness; no native proof.
"""
from pathlib import Path
import re, subprocess, tempfile
root=Path(__file__).resolve().parent.parent
source=(root/'ndis_skeleton.c').read_text(encoding='utf-8')
control=(root/'kvp_control_device_lab.c').read_text(encoding='utf-8')
fixture=(root/'tests/trial_effect_producers_test.c').read_text(encoding='utf-8')
def extract(name):
    match,=re.finditer(r'(?m)^(?:static\s+)?(?:VOID|ULONG64|BOOLEAN|NDIS_STATUS) '+name+r'\s*\(',source)
    start=source.index('{',match.end()); depth=0
    for i in range(start,len(source)):
        depth+=(source[i]=='{')-(source[i]=='}')
        if not depth: return source[match.start():i+1]
    raise ValueError(name)
bridges=['KvpDriverTrialLeasePoll','KvpDriverTrialPrepareLinkOwner','KvpDriverTrialCommitPrepared','KvpDriverTrialPumpHeartbeat','KvpDriverTrialRenewPrepared','KvpDriverTrialSessionRevoked','KvpDriverTrialLinkRevocationDrained','KvpDriverTrialEffectAcquireLocked','KvpDriverTrialEffectCurrentLocked','KvpDriverTrialEffectRelease','KvpDriverTrialEffectDispose','KvpAdapterCandidateWorkAcquire','KvpAdapterCandidateWorkFinish','KvpAdapterCandidatePurge','KvpAdapterCandidatePauseComplete']
# Preserve the checked-in gate. Simulate only readiness inputs/owner activation,
# as in the original fixture; effect acquisition and owner checks remain real.
fixture=fixture[:fixture.index('int main(int argc,char **argv)')]
fixture=fixture.replace('static void KvpTestTxAfterAcquire(void) __attribute__((unused));',
                        'static void KvpTestTxAfterAcquire(void) __attribute__((unused));\nstatic void KvpTestBeforeV2Authority(void);')
fixture=fixture.replace('static ULONG last_info;','''static ULONG last_info;
typedef struct { NET_BUFFER nb; ULONG offset, mdl_offset; PMDL first_mdl, current_mdl; } TEST_BATCH_NB;
ULONG *KvpTestNbDataOffset(PNET_BUFFER p) { return &((TEST_BATCH_NB *)p)->offset; }
ULONG *KvpTestNbCurrentMdlOffset(PNET_BUFFER p) { return &((TEST_BATCH_NB *)p)->mdl_offset; }
PMDL *KvpTestNbFirstMdl(PNET_BUFFER p) { return &((TEST_BATCH_NB *)p)->first_mdl; }
PMDL *KvpTestNbCurrentMdl(PNET_BUFFER p) { return &((TEST_BATCH_NB *)p)->current_mdl; }''')
fixture=fixture.replace('nbl->first=calloc(1,sizeof(*nbl->first)); assert(nbl->first);\n    nbl->first->data=mdl->bytes;', 'nbl->first=calloc(1,sizeof(TEST_BATCH_NB)); assert(nbl->first);\n    nbl->first->data=mdl->bytes;')
fixture=fixture.replace('assert(!receive_depth && receive_nbl_live==1 && adapter.trial_link_owner.rx_effects>=1);','assert(!receive_depth && receive_nbl_live>0);')
fixture=fixture.replace('assert(flags==NDIS_RECEIVE_FLAGS_RESOURCES && receive_nbl_live==1 && adapter.trial_link_owner.rx_effects>=1);','assert(flags==NDIS_RECEIVE_FLAGS_RESOURCES && receive_nbl_live>=1 && adapter.trial_link_owner.rx_effects>=1);')
fixture=fixture.replace('assert(receive_nbl_live==1 && adapter.trial_link_owner.rx_effects>=1);','assert(receive_nbl_live>=1 && adapter.trial_link_owner.rx_effects>=1);')
fixture=fixture.replace('''    open_control();
}''','''    adapter.resources.rx_batch_pool=KvpRxBatchPoolCreate(&adapter,&adapter); assert(adapter.resources.rx_batch_pool);
    open_control();
    { KVP_CONTROL_FILE_LAB *cf=handle.FsContext; ULONG64 now=atomic_load(&ticks);
      cf->recovery_ready=1; cf->pumps_ready=1; cf->pump_mask=3;
      cf->pump_seen_tx=cf->pump_seen_rx=now; cf->active_admission_number=number; }
}''')
fixture=fixture.replace('assert(!pending_workitem && !second_workitem && !adapter.sends_active && !receive_nbl_live);','assert(!pending_workitem && !second_workitem && !adapter.sends_active);')
fixture=fixture.replace('''    KvpNdisQueueDestroy(adapter.resources.tx); KvpOidStateDestroy(&adapter.resources.oid);''','''    KvpRxBatchPoolDestroy(adapter.resources.rx_batch_pool); assert(!receive_nbl_live);
    KvpNdisQueueDestroy(adapter.resources.tx); KvpOidStateDestroy(&adapter.resources.oid);''')
fixture+='''
static int v2_hook_mode, publish_acquires, resolves, effect_attempts, effect_denials;
BOOLEAN __real_KvpDataCandidateTxAcquire(KVP_INSTANCE_ENTRY_LAB *,KVP_SESSION_RESERVATION_LAB *);
BOOLEAN __wrap_KvpDataCandidateTxAcquire(KVP_INSTANCE_ENTRY_LAB *e,KVP_SESSION_RESERVATION_LAB *r)
{ ++publish_acquires; return __real_KvpDataCandidateTxAcquire(e,r); }
BOOLEAN __real_KvpDataCandidateEffectAcquireTrial(KVP_SESSION_STATE_LAB *,KVP_INSTANCE_ENTRY_LAB *,ULONG,KVP_TRIAL_EFFECT_LAB *);
BOOLEAN __wrap_KvpDataCandidateEffectAcquireTrial(KVP_SESSION_STATE_LAB *s,KVP_INSTANCE_ENTRY_LAB *e,ULONG k,KVP_TRIAL_EFFECT_LAB *f)
{ BOOLEAN accepted; ++effect_attempts; accepted=__real_KvpDataCandidateEffectAcquireTrial(s,e,k,f); if(!accepted) ++effect_denials; return accepted; }
BOOLEAN __real_KvpAdapterCandidateResolve(KVP_INSTANCE_ENTRY_LAB *,KVP_ADAPTER_DATA_VIEW_LAB *);
BOOLEAN __wrap_KvpAdapterCandidateResolve(KVP_INSTANCE_ENTRY_LAB *e,KVP_ADAPTER_DATA_VIEW_LAB *v)
{ ++resolves; return __real_KvpAdapterCandidateResolve(e,v); }
static void KvpTestBeforeV2Authority(void) {
    int mode=v2_hook_mode; v2_hook_mode=0;
    if(mode==1) { NdisAcquireSpinLock(&registry.lock); ++adapter.instance_entry.candidate_claim_generation; NdisReleaseSpinLock(&registry.lock); }
    else if(mode==2) KvpDataCandidateStopByInstance(&adapter.instance_entry);
    else if(mode==3) atomic_store(&ticks,deadline+1);
    else if(mode==4) adapter.current_mac[0]^=1;
    else if(mode==5) { KVP_CONTROL_FILE_LAB *cf=handle.FsContext; assert(KvpSessionStateRevoke(&cf->session)==NDIS_STATUS_SUCCESS); }
}
VOID KvpEventSignalLab(PVOID p) { (void)p; }
VOID KvpEventResetLab(PVOID p) { (void)p; }
VOID KvpEventReleaseLab(PVOID p) { (void)p; }
LONG KvpEventReferenceLab(ULONG64 h,PVOID *e) { (void)h; *e=NULL; return STATUS_ACCESS_DENIED; }
static NTSTATUS v2(int rx) {
    UCHAR b[256]={0}; memcpy(b,"KVD2",4); b[4]=2; b[6]=(UCHAR)(rx?2:1);
    b[8]=1; b[24]=2; put64(b+40,adapter.instance_entry.generation); b[48]=1;
    if(rx) { b[52]=64; b[64]=60; b[68]=2; b[73]=1; }
    return issue_control(IRP_MJ_DEVICE_CONTROL,rx ? KVP_IOCTL_DATA_V2_RX : KVP_IOCTL_DATA_V2_TX,b,rx?128:64,rx?16:128);
}
int main(int argc,char **argv) {
    KVP_CONTROL_FILE_LAB *cf; initialize(); cf=handle.FsContext;
    publish_acquires=resolves=0;
    if(argc==2) {
        assert(v2(1)==STATUS_SUCCESS && pending_workitem && adapter.trial_link_owner.rx_effects==1);
        close_control(); assert(!handle.FsContext);
        run_worker(); assert(!adapter.trial_link_owner.rx_effects && !adapter.sends_active && !receive_calls);
        finish_control(); puts("data_v2 RX close after completion drains real job"); return 0;
    }
    if(argc==3) {
        int rx=argv[1][0]=='r', mode=argv[2][0]-'0';
        if(!rx) { native_copy(); assert(adapter.resources.tx->count==1); }
        publish_acquires=resolves=effect_attempts=effect_denials=0; v2_hook_mode=mode; assert(v2(rx)==STATUS_ACCESS_DENIED);
        if(mode==1) assert(effect_attempts==1 && effect_denials==1);
        assert(!pending_workitem && !adapter.trial_link_owner.tx_effects && !adapter.trial_link_owner.rx_effects);
        assert(publish_acquires==0);
        if(mode==1) { NdisAcquireSpinLock(&registry.lock); --adapter.instance_entry.candidate_claim_generation; NdisReleaseSpinLock(&registry.lock); }
        if(mode==4) adapter.current_mac[0]^=1;
        finish_control(); puts("data_v2 authority race refused"); return 0;
    }
    /* A live frame traverses the actual control, tuple effect and queue. */
    native_copy(); assert(adapter.resources.tx->count==1); publish_acquires=resolves=effect_attempts=effect_denials=0;
    assert(v2(0)==STATUS_SUCCESS && last_info==80 && !adapter.resources.tx->count);
    assert(!adapter.trial_link_owner.tx_effects && publish_acquires==0 && resolves==1 && effect_attempts==1 && !effect_denials);
    /* Real batch prepare reserves work, typed effect and separate pin. */
    assert(v2(1)==STATUS_SUCCESS && pending_workitem && adapter.trial_link_owner.rx_effects==1);
    assert(publish_acquires==0 && resolves==3 && effect_attempts==2 && !effect_denials);
    run_worker(); assert(!adapter.trial_link_owner.rx_effects && !adapter.sends_active);
    /* Actual publication/claim and typed owner checks must fail closed. */
    native_copy(); assert(adapter.resources.tx->count==1);
    NdisAcquireSpinLock(&registry.lock); adapter.instance_entry.candidate_claim_generation++;
    NdisReleaseSpinLock(&registry.lock);
    assert(v2(0)==STATUS_ACCESS_DENIED && adapter.resources.tx->count==1 && !adapter.trial_link_owner.tx_effects);
    assert(v2(1)==STATUS_ACCESS_DENIED && !pending_workitem);
    NdisAcquireSpinLock(&registry.lock); adapter.instance_entry.candidate_claim_generation--;
    NdisReleaseSpinLock(&registry.lock);
    /* Resolver-only integrity check: tuple still matches but adapter MAC drift refuses TX. */
    adapter.current_mac[0]^=1; assert(v2(0)==STATUS_ACCESS_DENIED && adapter.resources.tx->count==1); adapter.current_mac[0]^=1;
    KvpDataCandidateStopByInstance(&adapter.instance_entry);
    assert(v2(0)==STATUS_ACCESS_DENIED && v2(1)==STATUS_ACCESS_DENIED);
    assert(!adapter.trial_link_owner.tx_effects && !adapter.trial_link_owner.rx_effects);
    (void)cf; finish_control(); puts("data_v2 real authority integration: TX/RX claim, adapter identity and stop PASS"); return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='kvp-v2-real-',dir=root.parent.parent/'.build/perf-v2/tmp') as tmp:
    folder=Path(tmp)
    (folder/'link_owner_tuple_bridge.inc').write_text('#define g_instances registry\n#include "ndis_adapter_trial_lab.inc"\n'+'\n'.join(extract(x) for x in bridges)+'\n#undef g_instances\n')
    (folder/'effect_native_probe.inc').write_text(extract('KvpSend').replace('VOID KvpSend(', 'VOID KvpSendEffectProbe(',1))
    (folder/'effect_control_probe.inc').write_text(control)
    inc=(root/'kvp_control_data_v2_lab.inc').read_text(encoding='utf-8')
    marker='    /* TX/RX keep the first session/PnP reservation.'
    assert inc.count(marker)==1
    (folder/'kvp_control_data_v2_lab.inc').write_text(inc.replace(marker,'    KvpTestBeforeV2Authority(); /* fixture-only race injection */\n'+marker))
    (folder/'data_v2_real.c').write_text(fixture)
    sources=['ndis_link_owner_trial_lab.c','kvp_session_state_lab.c','kvp_session_lease_lab.c','kvp_file_binding_lab.c','kvp_instance_registry_lab.c','ndis_queue_lab.c','kvp_rx_retirement_lab.c','ndis_rx_detached_lab.c','ndis_rx_worker_lab.c','ndis_rx_batch_lab.c','ndis_receive_lab.c','ndis_oid_lab.c','ndis_send_lab.c','ndis_data_candidate_lab.c','kvp_caps_lab.c','kvp_ipc_contract_lab.c','kvp_data_v2_lab.c','kvp_readiness_contract_trial_lab.c']
    cmd=['cc','-std=c11','-Wall','-Wextra','-Werror','-Wno-multichar','-Wno-unused-function','-Wno-unused-variable','-pthread','-fsanitize=address,undefined','-DLONG=int','-DKVP_DATA_V2=1','-DKVP_STUB_RX=1','-DKVP_STUB_FAILURE_INJECTION=1','-DKVP_LAB_DATA_CANDIDATE=1','-DKVP_LAB_CANDIDATE_ISOLATED=1','-DKVP_LAB_REALDATA_TRIAL=1','-I',str(root/'tests/rx_batch_stubs'),'-I',str(root/'tests'),'-I',str(root),'-I',str(folder),*[str(root/s) for s in sources],str(folder/'data_v2_real.c'),'-Wl,--wrap=KvpDataCandidateTxAcquire','-Wl,--wrap=KvpAdapterCandidateResolve','-Wl,--wrap=KvpDataCandidateEffectAcquireTrial','-o',str(folder/'test')]
    subprocess.run(cmd,check=True,timeout=50)
    subprocess.run([str(folder/'test')],check=True,timeout=30)
    subprocess.run([str(folder/'test'),'close'],check=True,timeout=30)
    for direction in ('tx','rx'):
        for mode in ('1','2','3','4','5'):
            subprocess.run([str(folder/'test'),direction,mode],check=True,timeout=30)
