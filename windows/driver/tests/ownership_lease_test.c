#include "kvp_session_lease_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static ULONG64 now_ticks;
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=now_ticks; return now_ticks; }
int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry;
    KVP_INSTANCE_ENTRY_LAB entry;
    KVP_FILE_BINDING_LAB file, file2, file3;
    KVP_SESSION_LEASE_LAB first, second, third;
    KVP_SESSION_SNAPSHOT_LAB snapshot;
    UCHAR id[16]={1}, mac[6]={2,0,0,0,0,1}, org[16]={2}, nonce[16]={3}, bad[16]={4}, zero[16]={0};
    ULONG64 deadline, next; int adapter;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&file,&registry);
    assert(KvpFileBindingBind(&file,42,entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionLeaseInitialize(&first,&file)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionLeaseInspect(&first,&snapshot)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionLeaseAdmit(&first,id,mac,42,entry.generation,zero,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_INVALID_DATA && deadline==0);
    assert(KvpSessionLeaseAdmit(&first,id,mac,42,entry.generation,org,nonce,KVP_LEASE_MIN_TICKS-1,&deadline)==NDIS_STATUS_INVALID_DATA);
    assert(KvpSessionLeaseAdmit(&first,id,mac,42,entry.generation,org,nonce,KVP_LEASE_MAX_TICKS+1,&deadline)==NDIS_STATUS_INVALID_DATA);
    assert(KvpSessionLeaseAdmit(&first,bad,mac,42,entry.generation,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionLeaseAdmit(&first,id,mac,43,entry.generation,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionLeaseAdmit(&first,id,mac,42,entry.generation+1,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_NOT_ACCEPTED);
    now_ticks=50;
    assert(KvpSessionLeaseAdmit(&first,id,mac,42,entry.generation,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_SUCCESS);
    assert(deadline==50+KVP_LEASE_MIN_TICKS);
    assert(KvpSessionLeaseAdmit(&first,id,mac,42,entry.generation,org,nonce,KVP_LEASE_MIN_TICKS,&next)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionLeaseInspect(&first,&snapshot)==NDIS_STATUS_SUCCESS && snapshot.deadline==deadline);
    assert(!memcmp(snapshot.instance_id,id,16) && !memcmp(snapshot.mac,mac,6) && !memcmp(snapshot.organization,org,16));
    assert(KvpSessionLeaseRenew(&first,nonce,deadline,KVP_LEASE_MIN_TICKS,&next)==NDIS_STATUS_NOT_ACCEPTED);
    now_ticks+=1;
    assert(KvpSessionLeaseRenew(&first,bad,deadline,KVP_LEASE_MIN_TICKS,&next)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionLeaseRenew(&first,nonce,deadline,KVP_LEASE_MIN_TICKS,&next)==NDIS_STATUS_SUCCESS && next==deadline+1);
    assert(KvpSessionLeaseRenew(&first,nonce,deadline,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_NOT_ACCEPTED);
    now_ticks=next;
    assert(KvpSessionLeaseInspect(&first,&snapshot)==NDIS_STATUS_NOT_ACCEPTED);
    assert(!snapshot.deadline && !snapshot.organization[0]);
    now_ticks=60; /* clock rollback cannot revive expired lease */
    assert(KvpSessionLeaseRenew(&first,nonce,next,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionLeaseAdmit(&first,id,mac,42,entry.generation,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_NOT_ACCEPTED);
    KvpSessionLeaseDestroy(&first);
    assert(KvpSessionLeaseInitialize(&second,&file)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpFileBindingClose(&file)==NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&file);
    KvpFileBindingInitialize(&file2,&registry);
    assert(KvpFileBindingBind(&file2,42,entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionLeaseInitialize(&second,&file2)==NDIS_STATUS_SUCCESS);
    now_ticks=100;
    assert(KvpSessionLeaseAdmit(&second,id,mac,42,entry.generation,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_SUCCESS);
    now_ticks=99;
    assert(KvpSessionLeaseInspect(&second,&snapshot)==NDIS_STATUS_NOT_ACCEPTED);
    now_ticks=101;
    assert(KvpSessionLeaseInspect(&second,&snapshot)==NDIS_STATUS_NOT_ACCEPTED);
    KvpSessionLeaseRevoke(&second); KvpSessionLeaseDestroy(&second);
    assert(KvpSessionLeaseInitialize(&third,&file2)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpFileBindingClose(&file2)==NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&file2);
    KvpFileBindingInitialize(&file3,&registry);
    assert(KvpFileBindingBind(&file3,42,entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionLeaseInitialize(&third,&file3)==NDIS_STATUS_SUCCESS);
    now_ticks=~(ULONG64)0-1;
    assert(KvpSessionLeaseAdmit(&third,id,mac,42,entry.generation,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_NOT_ACCEPTED);
    now_ticks=200;
    assert(KvpSessionLeaseAdmit(&third,id,mac,42,entry.generation,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionLeaseInspect(&third,&snapshot)==NDIS_STATUS_NOT_ACCEPTED);
    KvpSessionLeaseDestroy(&third);
    assert(KvpFileBindingClose(&file3)==NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&file3); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: lease identity, expiry, monotonic clock, renewal and terminal revocation"); return 0;
}
