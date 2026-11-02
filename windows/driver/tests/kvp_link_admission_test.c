#include "kvp_link_admission_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>

static KVP_LINK_ADMISSION_LAB gate;
static void *attempt_stale(void *unused)
{
    unsigned i; (void)unused;
    for (i = 0; i < 10000; ++i) {
        (void)KvpLinkAdmissionQuicVerified(&gate, 3, 42);
        (void)KvpLinkAdmissionLeaseActive(&gate, 3, 42);
        (void)KvpLinkAdmissionConsumersRunning(&gate, 3, 42, 1, 1);
        (void)KvpLinkAdmissionIsReady(&gate, 3);
    }
    return NULL;
}

int main(void)
{
    ULONG64 epoch; pthread_t thread; unsigned i;
    KvpLinkAdmissionInitialize(&gate);
    assert(!KvpLinkAdmissionIsReady(&gate, 1));
    assert(!KvpLinkAdmissionQuicVerified(&gate, 1, 42));
    assert(KvpLinkAdmissionResume(&gate) == 1);
    assert(!KvpLinkAdmissionResume(&gate));
    assert(!KvpLinkAdmissionLeaseActive(&gate, 1, 42));
    assert(!KvpLinkAdmissionQuicVerified(&gate, 1, 0));
    assert(!KvpLinkAdmissionQuicVerified(&gate, 2, 42));
    assert(KvpLinkAdmissionQuicVerified(&gate, 1, 42));
    assert(!KvpLinkAdmissionQuicVerified(&gate, 1, 43));
    assert(!KvpLinkAdmissionLeaseActive(&gate, 1, 43));
    assert(!KvpLinkAdmissionConsumersRunning(&gate, 1, 42, 1, 1));
    assert(!KvpLinkAdmissionIsReady(&gate, 1));
    assert(KvpLinkAdmissionLeaseActive(&gate, 1, 42));
    assert(!KvpLinkAdmissionConsumersRunning(&gate, 1, 42, 1, 0));
    assert(!KvpLinkAdmissionConsumersRunning(&gate, 1, 42, 0, 1));
    assert(!KvpLinkAdmissionIsReady(&gate, 1));
    assert(KvpLinkAdmissionConsumersRunning(&gate, 1, 42, 1, 1));
    assert(KvpLinkAdmissionIsReady(&gate, 1));
    KvpLinkAdmissionInvalidate(&gate);
    assert(!KvpLinkAdmissionIsReady(&gate, 1));
    assert(!KvpLinkAdmissionQuicVerified(&gate, 1, 42));
    assert(KvpLinkAdmissionResume(&gate) == 2);
    assert(!KvpLinkAdmissionIsReady(&gate, 2));
    assert(!KvpLinkAdmissionLeaseActive(&gate, 2, 42));
    assert(KvpLinkAdmissionQuicVerified(&gate, 2, 42));
    assert(KvpLinkAdmissionLeaseActive(&gate, 2, 42));
    assert(KvpLinkAdmissionConsumersRunning(&gate, 2, 42, 1, 1));
    assert(KvpLinkAdmissionIsReady(&gate, 2));
    KvpLinkAdmissionInvalidate(&gate);
    epoch = KvpLinkAdmissionResume(&gate);
    assert(epoch == 3);
    assert(pthread_create(&thread, NULL, attempt_stale, NULL) == 0);
    for (i = 0; i < 10000; ++i) {
        KvpLinkAdmissionInvalidate(&gate);
        assert(KvpLinkAdmissionResume(&gate) > 3);
    }
    assert(pthread_join(thread, NULL) == 0);
    assert(!KvpLinkAdmissionIsReady(&gate, 3));
    assert(!KvpLinkAdmissionQuicVerified(&gate, 3, 42));
    KvpLinkAdmissionRemove(&gate);
    assert(!KvpLinkAdmissionResume(&gate));
    assert(!KvpLinkAdmissionQuicVerified(&gate, 4, 42));
    assert(!KvpLinkAdmissionIsReady(&gate, 4));
    KvpLinkAdmissionDestroy(&gate);
    KvpLinkAdmissionInitialize(&gate);
    gate.epoch = ~(ULONG64)0;
    assert(KvpLinkAdmissionResume(&gate) == ~(ULONG64)0);
    KvpLinkAdmissionInvalidate(&gate);
    assert(!KvpLinkAdmissionResume(&gate));
    assert(!KvpLinkAdmissionIsReady(&gate, 0));
    KvpLinkAdmissionDestroy(&gate);
    /* Consumer failure revokes the complete epoch, including QUIC and lease.
     * Delayed notifications cannot take down the successor. */
    KvpLinkAdmissionInitialize(&gate);
    assert(KvpLinkAdmissionResume(&gate) == 1);
    assert(KvpLinkAdmissionQuicVerified(&gate, 1, 42));
    assert(KvpLinkAdmissionLeaseActive(&gate, 1, 42));
    assert(KvpLinkAdmissionConsumersRunning(&gate, 1, 42, 1, 1));
    assert(!KvpLinkAdmissionConsumerStopped(&gate, 1, 43));
    assert(KvpLinkAdmissionIsReady(&gate, 1));
    assert(KvpLinkAdmissionConsumerStopped(&gate, 1, 42));
    assert(!KvpLinkAdmissionIsReady(&gate, 1));
    assert(KvpLinkAdmissionResume(&gate) == 2);
    assert(KvpLinkAdmissionQuicVerified(&gate, 2, 42));
    assert(KvpLinkAdmissionLeaseActive(&gate, 2, 42));
    assert(KvpLinkAdmissionConsumersRunning(&gate, 2, 42, 1, 1));
    assert(!KvpLinkAdmissionConsumerStopped(&gate, 1, 42));
    assert(KvpLinkAdmissionIsReady(&gate, 2));
    KvpLinkAdmissionDestroy(&gate);
    KvpLinkAdmissionInitialize(&gate);
    gate.epoch = ~(ULONG64)0;
    assert(KvpLinkAdmissionResume(&gate) == ~(ULONG64)0);
    assert(KvpLinkAdmissionQuicVerified(&gate, ~(ULONG64)0, 42));
    assert(KvpLinkAdmissionConsumerStopped(&gate, ~(ULONG64)0, 42));
    assert(!KvpLinkAdmissionResume(&gate));
    assert(!KvpLinkAdmissionIsReady(&gate, ~(ULONG64)0));
    KvpLinkAdmissionDestroy(&gate);
    puts("LAB_ONLY link admission: stale epochs, partial consumers and teardown fail closed");
    return 0;
}
