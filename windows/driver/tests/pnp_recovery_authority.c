/* LAB_ONLY: uses the existing real-authority fixture, with simulated NDIS and
 * explicitly injected readiness/owner activation. Not a native Halt test. */
static NTSTATUS revoke_with(UCHAR n, int allowed) {
    UCHAR b[24]={0}; IRP irp={0};
    memcpy(b,"KVX1",4); b[4]=1; b[8]=n;
    irp.RequestorMode=allowed; irp.stack.MajorFunction=IRP_MJ_DEVICE_CONTROL;
    irp.stack.FileObject=&handle; irp.stack.Parameters.DeviceIoControl.IoControlCode=KVP_IOCTL_SESSION_REVOKE_LAB;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength=24; irp.AssociatedIrp.SystemBuffer=b;
    return dispatch[IRP_MJ_DEVICE_CONTROL](&device,&irp);
}
int main(int argc,char **argv) {
    KVP_CONTROL_FILE_LAB *cf; UCHAR b[40]={0}; ULONG64 gen;
    assert(argc==2); initialize(); cf=handle.FsContext; gen=adapter.instance_entry.generation;
    if(!strcmp(argv[1],"nonce")) {
        native_copy(); assert(adapter.resources.tx->count==1);
        assert(revoke_with(4,1)==STATUS_ACCESS_DENIED);
        assert(adapter.resources.tx->count==1 && !cf->session.lease.sealed);
        assert(revoke_with(3,0)==STATUS_ACCESS_DENIED);
        assert(adapter.resources.tx->count==1 && !cf->session.lease.sealed);
        assert(v2(0)==STATUS_SUCCESS);
        close_control(); assert(revoke_with(3,1)==STATUS_ACCESS_DENIED);
        finish_control(); puts("PASS refus nonce/SID et ancien handle, sans purge"); return 0;
    }
    if(!strcmp(argv[1],"expiry")) {
        atomic_store(&ticks,deadline);
        assert(v2(0)==STATUS_ACCESS_DENIED && v2(1)==STATUS_ACCESS_DENIED);
        assert(revoke_with(4,1)==STATUS_ACCESS_DENIED);
        assert(KvpSessionLeaseMatchesRevocation(&cf->session.lease,nonce));
        assert(revoke_with(3,1)==STATUS_SUCCESS);
        memcpy(b,"KVR1",4); b[4]=1; b[8]=3; put64(b+24,deadline); put64(b+32,KVP_LEASE_MIN_TICKS);
        assert(issue_control(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_RENEW_LAB,b,40,16)==STATUS_ACCESS_DENIED);
        finish_control(); puts("PASS expiration: nonce authentifie le teardown sans redonner acces"); return 0;
    }
    assert(!strcmp(argv[1],"pnp"));
    assert(KvpInstanceRecordHaltDrain(&registry,&adapter.instance_entry)!=NDIS_STATUS_SUCCESS);
    KvpDataCandidateStopByInstance(&adapter.instance_entry);
    assert(KvpSessionStateRevoke(&cf->session)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionLeaseMatchesRevocation(&cf->session.lease,nonce));
    assert(v2(0)==STATUS_ACCESS_DENIED && v2(1)==STATUS_ACCESS_DENIED);
    assert(KvpInstanceWithdrawAndDrain(&registry,&adapter.instance_entry)==NDIS_STATUS_SUCCESS);
    assert(!KvpInstanceHaltDrained(&registry,42,gen));
    assert(revoke_with(3,1)==STATUS_DEVICE_BUSY);
    assert(!KvpInstanceHaltDrained(&registry,42,gen));
    /* These are the fixture's real teardown steps, not native MiniportHalt. */
    assert(!pending_workitem && !adapter.sends_active && !adapter.trial_link_owner.tx_effects && !adapter.trial_link_owner.rx_effects);
    assert(KvpLinkOwnerTrialRevocationDrained(&adapter.trial_link_owner));
    KvpLinkOwnerTrialDestroy(&adapter.trial_link_owner);
    KvpRxBatchPoolDestroy(adapter.resources.rx_batch_pool); assert(!receive_nbl_live);
    KvpNdisQueueDestroy(adapter.resources.tx); KvpOidStateDestroy(&adapter.resources.oid);
    assert(KvpInstanceRecordHaltDrain(&registry,&adapter.instance_entry)==NDIS_STATUS_SUCCESS);
    assert(!KvpInstanceHaltDrained(&registry,42,gen+1));
    assert(revoke_with(3,1)==STATUS_SUCCESS);
    close_control(); NdisFreeSpinLock(&adapter.send_lock); KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
    puts("PASS retrait: absence refusee puis recu de drainage exact"); return 0;
}
