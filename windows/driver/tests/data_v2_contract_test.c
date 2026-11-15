#include "kvp_data_v2_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static void put32(unsigned char *p, unsigned value)
{ unsigned i; for(i=0;i<4;++i) p[i]=(unsigned char)(value>>(8*i)); }
int main(void)
{
    unsigned char bytes[KVP_DATA_V2_MAX_REQUEST]={0}, reply[16]={0};
    KvpIpcBindingLab binding={{1},{2},7}; KvpDataV2RequestLab request;
    unsigned n,i; size_t used;
    memcpy(bytes,"KVD2",4); bytes[4]=2; bytes[6]=1; bytes[8]=1; bytes[24]=2; bytes[40]=7;
    put32(bytes+48,64);
    assert(KvpDataV2ParseLab(bytes,64,&binding,&request) && request.count==64);
    bytes[56]=1; assert(!KvpDataV2ParseLab(bytes,64,&binding,&request)); bytes[56]=0;
    for(i=0;i<64;++i) { unsigned char saved=bytes[i];
        if((i>=8 && i<48) || i==4 || i==5 || i==7) {
            bytes[i]^=0x80; assert(!KvpDataV2ParseLab(bytes,64,&binding,&request)); bytes[i]=saved;
        }
    }
    bytes[6]=2;
    for(n=1;n<=64;++n) {
        used=64; put32(bytes+48,n);
        for(i=0;i<n;++i) { put32(bytes+used,1514); memset(bytes+used+4,0x42,1514); used+=1518; }
        put32(bytes+52,(unsigned)(used-64));
        assert(KvpDataV2ParseLab(bytes,used,&binding,&request) && request.count==n);
        assert(request.frames[n-1].length==1514);
        assert(!KvpDataV2ParseLab(bytes,used-1,&binding,&request));
    }
    bytes[64+4+12]=0x81; bytes[64+4+13]=0;
    assert(!KvpDataV2ParseLab(bytes,used,&binding,&request));
    memset(bytes+64,0,sizeof(bytes)-64); bytes[6]=3;put32(bytes+48,0);put32(bytes+52,0);bytes[56]=1;
    assert(KvpDataV2ParseLab(bytes,64,&binding,&request) && request.event_handle==1);
    bytes[6]=4;assert(!KvpDataV2ParseLab(bytes,64,&binding,&request));bytes[56]=0;
    assert(KvpDataV2ParseLab(bytes,64,&binding,&request));
    KvpDataV2WriteReplyLab(reply,1,64,1518*64); assert(!memcmp(reply,"KVR2",4) && reply[8]==64);
    puts("PASS LAB_ONLY contrat KVD2 : 1..64 trames, tailles, identites, VLAN, tronquage, evenements et statistiques");
    return 0;
}
