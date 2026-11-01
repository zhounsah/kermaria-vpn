#include "../ndis_identity_lab.h"
#include <assert.h>
#include <stdio.h>
typedef struct { ULONG title, type, length; UCHAR data[16]; } VALUE;
static VALUE stored;
static int present, read_error, write_error, rng_error, rng_zero, mismatch, collision, reservations, writes;
VOID NdisMGetDeviceProperty(NDIS_HANDLE a,PDEVICE_OBJECT *p,PVOID b,PVOID c,PVOID d,PVOID e)
{ (void)a;(void)b;(void)c;(void)d;(void)e; *p=(void*)1; }
NTSTATUS IoOpenDeviceRegistryKey(PDEVICE_OBJECT p,ULONG flags,ULONG access,HANDLE *h)
{ assert(p && flags==PLUGPLAY_REGKEY_DEVICE && access==(KEY_QUERY_VALUE|KEY_SET_VALUE)); *h=(void*)2; return STATUS_SUCCESS; }
NTSTATUS ZwQueryValueKey(HANDLE h,PUNICODE_STRING name,int cls,PVOID out,ULONG len,ULONG *bytes)
{
    assert(h && !wcscmp(name->Buffer,L"KermariaInstanceIdV1") && cls==KeyValuePartialInformation);
    if (read_error) return STATUS_UNSUCCESSFUL;
    if (!present) return STATUS_OBJECT_NAME_NOT_FOUND;
    assert(len>=sizeof(stored)); memcpy(out,&stored,sizeof(stored));
    *bytes=(ULONG)(offsetof(VALUE,data)+stored.length);
    if (mismatch && writes) ((VALUE*)out)->data[15]^=1;
    return STATUS_SUCCESS;
}
NTSTATUS ZwSetValueKey(HANDLE h,PUNICODE_STRING name,ULONG t,ULONG type,PVOID data,ULONG len)
{
    (void)t; assert(h && !wcscmp(name->Buffer,L"KermariaInstanceIdV1") && len==16);
    ++writes; if (write_error) return STATUS_UNSUCCESSFUL;
    stored.type=type; stored.length=len; memcpy(stored.data,data,len); present=1; return STATUS_SUCCESS;
}
NTSTATUS ZwClose(HANDLE h) { assert(h); return STATUS_SUCCESS; }
NTSTATUS BCryptGenRandom(PVOID p,UCHAR *b,ULONG n,ULONG flags)
{
    (void)p; assert(n==16 && flags==BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    memset(b,rng_zero?0:0xa5,n); return rng_error?STATUS_UNSUCCESSFUL:STATUS_SUCCESS;
}
static NDIS_STATUS reserve(PVOID c,const UCHAR id[16])
{ (void)c; assert(id[0]); if(collision) return NDIS_STATUS_FAILURE; ++reservations; return NDIS_STATUS_SUCCESS; }
static VOID release(PVOID c,const UCHAR id[16]) { (void)c;(void)id; --reservations; }
static NDIS_STATUS run(UCHAR out[16]) { return KvpAcquirePersistentInstanceId((void*)3,NULL,reserve,release,out); }
int main(void)
{
    UCHAR first[16], second[16], zero[16]={0};
    assert(run(first)==NDIS_STATUS_SUCCESS && reservations==1 && writes==1);
    release(NULL,first);
    assert(run(second)==NDIS_STATUS_SUCCESS && !memcmp(first,second,16) && writes==1);
    release(NULL,second);
    stored.type=1; assert(run(second)!=NDIS_STATUS_SUCCESS && !memcmp(second,zero,16));
    stored.type=REG_BINARY; stored.length=15; assert(run(second)!=NDIS_STATUS_SUCCESS);
    stored.length=16; memset(stored.data,0,16); assert(run(second)!=NDIS_STATUS_SUCCESS);
    memset(stored.data,0xa5,16); collision=1; assert(run(second)!=NDIS_STATUS_SUCCESS && !reservations);
    collision=0; present=0; rng_error=1; assert(run(second)!=NDIS_STATUS_SUCCESS); rng_error=0;
    rng_zero=1; assert(run(second)!=NDIS_STATUS_SUCCESS); rng_zero=0;
    read_error=1; assert(run(second)!=NDIS_STATUS_SUCCESS); read_error=0;
    write_error=1; assert(run(second)!=NDIS_STATUS_SUCCESS && !reservations); write_error=0;
    mismatch=1; assert(run(second)!=NDIS_STATUS_SUCCESS && !reservations && !memcmp(second,zero,16));
    puts("LAB_ONLY: PnP instance ID persistence, collisions, malformed storage and failures"); return 0;
}
