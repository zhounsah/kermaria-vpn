/* LAB_ONLY: fake PnP registry and deterministic RNG. The fake RNG is used
 * only by this user-mode test and is never linked into the driver. */
#include "ndis_identity_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

typedef struct { ULONG title, type, length; UCHAR data[16]; } VALUE;
typedef struct {
    VALUE id, mac;
    int id_present, mac_present, fail_write, corrupt_readback, writes;
    UCHAR seed;
} STORE;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static UCHAR live_ids[2][16], live_macs[2][6];
static int used_ids[2], used_macs[2];
static atomic_int start;
static _Thread_local STORE *current_store;

VOID NdisMGetDeviceProperty(NDIS_HANDLE a, PDEVICE_OBJECT *p, PVOID b, PVOID c, PVOID d, PVOID e)
{ (void)b; (void)c; (void)d; (void)e; *p = a; }
NTSTATUS IoOpenDeviceRegistryKey(PDEVICE_OBJECT p, ULONG f, ULONG a, HANDLE *h)
{ assert(p && f == PLUGPLAY_REGKEY_DEVICE && a == (KEY_QUERY_VALUE|KEY_SET_VALUE)); *h = p; return STATUS_SUCCESS; }
NTSTATUS ZwQueryValueKey(HANDLE h, PUNICODE_STRING n, int cls, PVOID out, ULONG len, ULONG *bytes)
{
    STORE *s = h; VALUE *value; int present;
    assert(s && n && cls == KeyValuePartialInformation);
    if (wcscmp(n->Buffer, L"KermariaInstanceIdV1") == 0) { value = &s->id; present = s->id_present; }
    else { assert(wcscmp(n->Buffer, L"KermariaIdentityV1") == 0); value = &s->mac; present = s->mac_present; }
    if (!present) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (len < offsetof(VALUE, data) + value->length) return STATUS_BUFFER_TOO_SMALL;
    memcpy(out, value, offsetof(VALUE, data) + value->length);
    *bytes = (ULONG)(offsetof(VALUE, data) + value->length);
    if (s->corrupt_readback && s->writes) ((VALUE *)out)->data[0] ^= 4;
    return STATUS_SUCCESS;
}
NTSTATUS ZwSetValueKey(HANDLE h, PUNICODE_STRING n, ULONG t, ULONG type, PVOID data, ULONG len)
{
    STORE *s = h; VALUE *value; int *present;
    (void)t; ++s->writes;
    if (s->fail_write) return STATUS_UNSUCCESSFUL;
    if (wcscmp(n->Buffer, L"KermariaInstanceIdV1") == 0) { value = &s->id; present = &s->id_present; }
    else { value = &s->mac; present = &s->mac_present; }
    assert(len <= sizeof(value->data)); value->type = type; value->length = len;
    memcpy(value->data, data, len); *present = 1; return STATUS_SUCCESS;
}
NTSTATUS ZwClose(HANDLE h) { assert(h); return STATUS_SUCCESS; }
NTSTATUS BCryptGenRandom(PVOID provider, UCHAR *bytes, ULONG length, ULONG flags)
{
    (void)provider; assert(current_store && flags == BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    memset(bytes, current_store->seed, length); return STATUS_SUCCESS;
}
static NDIS_STATUS reserve_id(PVOID context, const UCHAR id[16])
{
    int i, slot = -1; (void)context; assert(pthread_mutex_lock(&lock) == 0);
    for (i = 0; i < 2; ++i) {
        if (used_ids[i] && !memcmp(live_ids[i], id, 16)) { pthread_mutex_unlock(&lock); return NDIS_STATUS_FAILURE; }
        if (!used_ids[i]) slot = i;
    }
    assert(slot >= 0); memcpy(live_ids[slot], id, 16); used_ids[slot] = 1;
    assert(pthread_mutex_unlock(&lock) == 0); return NDIS_STATUS_SUCCESS;
}
static VOID release_id(PVOID context, const UCHAR id[16])
{
    int i; (void)context; assert(pthread_mutex_lock(&lock) == 0);
    for (i = 0; i < 2; ++i) if (used_ids[i] && !memcmp(live_ids[i], id, 16)) break;
    assert(i < 2); used_ids[i] = 0; assert(pthread_mutex_unlock(&lock) == 0);
}
static NDIS_STATUS reserve_mac(PVOID context, const UCHAR mac[6])
{
    int i, slot = -1; (void)context; assert(pthread_mutex_lock(&lock) == 0);
    for (i = 0; i < 2; ++i) {
        if (used_macs[i] && !memcmp(live_macs[i], mac, 6)) { pthread_mutex_unlock(&lock); return NDIS_STATUS_FAILURE; }
        if (!used_macs[i]) slot = i;
    }
    assert(slot >= 0); memcpy(live_macs[slot], mac, 6); used_macs[slot] = 1;
    assert(pthread_mutex_unlock(&lock) == 0); return NDIS_STATUS_SUCCESS;
}
static VOID release_mac(PVOID context, const UCHAR mac[6])
{
    int i; (void)context; assert(pthread_mutex_lock(&lock) == 0);
    for (i = 0; i < 2; ++i) if (used_macs[i] && !memcmp(live_macs[i], mac, 6)) break;
    assert(i < 2); used_macs[i] = 0; assert(pthread_mutex_unlock(&lock) == 0);
}
static NDIS_STATUS get_id(STORE *store, UCHAR out[16])
{ current_store = store; return KvpAcquirePersistentInstanceId(store, NULL, reserve_id, release_id, out); }
static NDIS_STATUS get_mac(STORE *store, UCHAR out[6])
{ current_store = store; return KvpAcquirePersistentIdentity(store, NULL, reserve_mac, release_mac, out); }
typedef struct { STORE *store; UCHAR id[16]; NDIS_STATUS result; } WORKER;
static void *race(void *arg)
{
    WORKER *w = arg; while (!atomic_load(&start)) { /* concurrent contenders */ }
    w->result = get_id(w->store, w->id); return NULL;
}
int main(void)
{
    STORE a = {.seed = 0x12}, b = {.seed = 0x34}, clone = {0}, zero = {0}, corrupt = {.seed=0x45};
    UCHAR ida[16], idb[16], idagain[16], maca[6], macb[6], tmp[16];
    pthread_t t1, t2; WORKER x, y;
    assert(get_id(&a, ida) == NDIS_STATUS_SUCCESS && get_mac(&a, maca) == NDIS_STATUS_SUCCESS);
    assert(get_id(&b, idb) == NDIS_STATUS_SUCCESS && get_mac(&b, macb) == NDIS_STATUS_SUCCESS);
    assert(memcmp(ida, idb, 16) && memcmp(maca, macb, 6));
    assert((maca[0] & 3) == 2 && (macb[0] & 3) == 2);
    clone = a; assert(get_id(&clone, tmp) != NDIS_STATUS_SUCCESS);
    assert(get_mac(&clone, tmp) != NDIS_STATUS_SUCCESS);
    release_id(NULL, ida); release_mac(NULL, maca);
    assert(get_id(&a, idagain) == NDIS_STATUS_SUCCESS && !memcmp(ida, idagain, 16));
    assert(a.writes == 2); /* one ID, one MAC, no write during reload */
    release_id(NULL, idagain); release_id(NULL, idb); release_mac(NULL, macb);
    assert(get_id(&zero, tmp) != NDIS_STATUS_SUCCESS && !zero.id_present);
    corrupt.fail_write = 1; assert(get_id(&corrupt, tmp) != NDIS_STATUS_SUCCESS);
    corrupt.fail_write = 0; corrupt.corrupt_readback = 1;
    assert(get_id(&corrupt, tmp) != NDIS_STATUS_SUCCESS);
    assert(!used_ids[0] && !used_ids[1]);
    corrupt.corrupt_readback = 0; corrupt.id.type = 1;
    assert(get_id(&corrupt, tmp) != NDIS_STATUS_SUCCESS);
    corrupt.id.type = REG_BINARY; corrupt.id.length = 15;
    assert(get_id(&corrupt, tmp) != NDIS_STATUS_SUCCESS);
    corrupt.id.length = 16; memset(corrupt.id.data, 0, 16);
    assert(get_id(&corrupt, tmp) != NDIS_STATUS_SUCCESS);
    memset(corrupt.id.data, 0xff, 16); /* Opaque ID may contain all 1 bits. */
    assert(get_id(&corrupt, tmp) == NDIS_STATUS_SUCCESS); release_id(NULL, tmp);
    memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b)); a.seed = b.seed = 0x55;
    x.store = &a; y.store = &b;
    assert(pthread_create(&t1, NULL, race, &x) == 0); assert(pthread_create(&t2, NULL, race, &y) == 0);
    atomic_store(&start, 1); assert(pthread_join(t1, NULL) == 0); assert(pthread_join(t2, NULL) == 0);
    assert((x.result == NDIS_STATUS_SUCCESS) != (y.result == NDIS_STATUS_SUCCESS));
    if (x.result == NDIS_STATUS_SUCCESS) release_id(NULL, x.id); else release_id(NULL, y.id);
    puts("LAB_ONLY: identites persistantes et collisions simulees avec doublures"); return 0;
}
