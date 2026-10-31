#include "../ndis_identity_lab.h"
#include <assert.h>
#include <stdio.h>
typedef struct { ULONG title, type, length; UCHAR data[6]; } Value;
static int present, read_error, write_error, rng_error, mismatch, collision, reservations, writes, reads, null_pdo;
static Value stored;
VOID NdisMGetDeviceProperty(NDIS_HANDLE a,PDEVICE_OBJECT *p,PVOID b,PVOID c,PVOID d,PVOID e) {(void)a;(void)b;(void)c;(void)d;(void)e; *p=null_pdo?NULL:(void*)1;}
NTSTATUS IoOpenDeviceRegistryKey(PDEVICE_OBJECT p,ULONG f,ULONG a,HANDLE *h) {(void)p; assert(f==PLUGPLAY_REGKEY_DEVICE && a==(KEY_QUERY_VALUE|KEY_SET_VALUE)); *h=(void*)2; return STATUS_SUCCESS;}
NTSTATUS ZwQueryValueKey(HANDLE h,PUNICODE_STRING n,int c,PVOID out,ULONG len,ULONG *bytes) {(void)h;(void)n;(void)c; ++reads; if(read_error) return STATUS_UNSUCCESSFUL; if(!present) return STATUS_OBJECT_NAME_NOT_FOUND; if(len<sizeof(stored)) return STATUS_BUFFER_TOO_SMALL; memcpy(out,&stored,sizeof(stored)); *bytes=(ULONG)(offsetof(Value,data)+stored.length); if(mismatch && writes) ((Value*)out)->data[5]^=1; return STATUS_SUCCESS;}
NTSTATUS ZwSetValueKey(HANDLE h,PUNICODE_STRING n,ULONG t,ULONG type,PVOID data,ULONG len) {(void)h;(void)n;(void)t; ++writes; if(write_error) return STATUS_UNSUCCESSFUL; stored.type=type; stored.length=len; memcpy(stored.data,data,len); present=1; return STATUS_SUCCESS;}
NTSTATUS ZwClose(HANDLE h) {(void)h;return STATUS_SUCCESS;}
NTSTATUS BCryptGenRandom(PVOID p,UCHAR *b,ULONG n,ULONG f) {(void)p; assert(f==BCRYPT_USE_SYSTEM_PREFERRED_RNG); memset(b,0xa5,n);return rng_error?STATUS_UNSUCCESSFUL:STATUS_SUCCESS;}
static NDIS_STATUS reserve(PVOID c,const UCHAR mac[6]) {(void)c;(void)mac; if(collision) return NDIS_STATUS_FAILURE; ++reservations; return NDIS_STATUS_SUCCESS;}
static VOID release(PVOID c,const UCHAR mac[6]) {(void)c;(void)mac; --reservations;}
static NDIS_STATUS run(UCHAR out[6]) {return KvpAcquirePersistentIdentity((void*)3,NULL,reserve,release,out);}
int main(void) {UCHAR a[6],b[6]; assert(run(a)==NDIS_STATUS_SUCCESS && reservations==1 && writes==1 && (a[0]&3)==2); release(NULL,a); assert(run(b)==NDIS_STATUS_SUCCESS && !memcmp(a,b,6) && writes==1); release(NULL,b); stored.type=1; assert(run(b)!=0 && writes==1); stored.type=REG_BINARY; stored.length=5; assert(run(b)!=0); stored.length=6; stored.data[0]=3; assert(run(b)!=0); stored.data[0]=2; collision=1; assert(run(b)!=0); collision=0; present=0; rng_error=1; assert(run(b)!=0); rng_error=0; read_error=1; assert(run(b)!=0); read_error=0; write_error=1; assert(run(b)!=0 && reservations==0); write_error=0; mismatch=1; assert(run(b)!=0 && reservations==0); assert(!memcmp(b,"\0\0\0\0\0\0",6)); puts("identity WDK adapter stubs LAB_ONLY: OK"); return 0;}
