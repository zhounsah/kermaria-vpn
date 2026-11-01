#include "../kvp_caps_lab.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>
int main(void)
{
    KvpIpcByte data[17] = {'K','V','Q','1',1,0,0,0}; size_t i;
    for (i=0; i<8; ++i) { data[i] ^= 0x80; assert(!KvpCapsLab(data,8,data,16)); data[i] ^= 0x80; }
    for (i=0; i<8; ++i) assert(!KvpCapsLab(data,i,data,16));
    assert(!KvpCapsLab(data,9,data,16));
    assert(!KvpCapsLab(data,8,data,15));
    assert(!KvpCapsLab(NULL,8,data,16)); assert(!KvpCapsLab(data,8,NULL,16));
    data[16] = 0xa5; assert(KvpCapsLab(data,8,data,16));
    assert(memcmp(data,"KVC1\1\0\0\0\0\0\0\0\0\0\0\0",16)==0 && data[16]==0xa5);
    puts("OK: caps codec malformed input, bounds and in-place buffer"); return 0;
}
