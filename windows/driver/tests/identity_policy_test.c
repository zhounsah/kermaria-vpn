#include "../identity_policy_lab.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>
typedef struct { KvpIdentityRead state; uint8_t mac[6]; size_t len; int rng, reserve, write, mismatch, releases, writes; } Store;
static KvpIdentityRead read_id(void *p, uint8_t out[6], size_t *len) { Store *s=p; memcpy(out,s->mac,6); *len=s->len; if (s->mismatch && s->writes) out[5]^=1; return s->state; }
static int random_id(void *p, uint8_t out[6]) { Store *s=p; memset(out, 0xa5, 6); return s->rng; }
static int reserve_id(void *p, const uint8_t mac[6]) { Store *s=p; (void)mac; return s->reserve; }
static void release_id(void *p, const uint8_t mac[6]) { Store *s=p; (void)mac; ++s->releases; }
static int write_id(void *p, const uint8_t mac[6]) { Store *s=p; ++s->writes; if (!s->write) return 0; memcpy(s->mac,mac,6); s->len=6; s->state=KVP_ID_FOUND; return 1; }
static KvpIdentityResult acquire(Store *s, uint8_t out[6]) { KvpIdentityOps ops={read_id,random_id,reserve_id,release_id,write_id,s}; return KvpIdentityAcquire(&ops,out); }
int main(void) {
    uint8_t a[6], b[6]; Store s={KVP_ID_ABSENT,{0},0,1,1,1,0,0,0};
    assert(acquire(&s,a)==KVP_ID_OK && (a[0]&3)==2 && s.writes==1);
    assert(acquire(&s,b)==KVP_ID_OK && !memcmp(a,b,6) && s.writes==1);
    s.len=5; assert(acquire(&s,b)==KVP_ID_INVALID);
    s.len=6; s.mac[0]=3; assert(acquire(&s,b)==KVP_ID_INVALID);
    s.mac[0]=0; assert(acquire(&s,b)==KVP_ID_OK && b[0]==0);
    s.mac[0]=0xAC; assert(acquire(&s,b)==KVP_ID_OK && b[0]==0xAC);
    memset(s.mac,0,6); assert(acquire(&s,b)==KVP_ID_INVALID);
    s.mac[5]=1;
    s.mac[0]=2; s.reserve=0; assert(acquire(&s,b)==KVP_ID_COLLISION);
    s.reserve=1; s.state=KVP_ID_READ_ERROR; assert(acquire(&s,b)==KVP_ID_IO_ERROR);
    s.state=KVP_ID_ABSENT; s.rng=0; assert(acquire(&s,b)==KVP_ID_RANDOM_ERROR);
    s.rng=1; s.write=0; assert(acquire(&s,b)==KVP_ID_IO_ERROR && s.releases==1);
    s.write=1; s.mismatch=1; assert(acquire(&s,b)==KVP_ID_IO_ERROR && s.releases==2);
    assert(!memcmp(b,"\0\0\0\0\0\0",6));
    puts("identity policy LAB_ONLY: OK"); return 0;
}
