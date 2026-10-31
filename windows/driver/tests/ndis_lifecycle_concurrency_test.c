#include "ndis_lifecycle_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>

#define WORKERS 16
#define ROUNDS 200

typedef struct { KVP_LIFECYCLE *state; int owns_completion; } WORKER;
static void *release_one(void *arg) {
    WORKER *worker = (WORKER *)arg;
    worker->owns_completion = KvpLifecycleRelease(worker->state);
    return NULL;
}
int main(void) {
    KVP_LIFECYCLE state;
    pthread_t threads[WORKERS];
    WORKER workers[WORKERS];
    int round, i, owners;
    KvpLifecycleInitialize(&state);
    for (round = 0; round < ROUNDS; ++round) {
        assert(KvpLifecycleRestart(&state) == NDIS_STATUS_SUCCESS);
        for (i = 0; i < WORKERS; ++i) assert(KvpLifecycleAcquire(&state));
        assert(KvpLifecyclePause(&state) == NDIS_STATUS_PENDING);
        for (i = 0; i < WORKERS; ++i) {
            workers[i].state = &state; workers[i].owns_completion = 0;
            assert(pthread_create(&threads[i], NULL, release_one, &workers[i]) == 0);
        }
        owners = 0;
        for (i = 0; i < WORKERS; ++i) {
            assert(pthread_join(threads[i], NULL) == 0);
            owners += workers[i].owns_completion;
        }
        assert(owners == 1);
        assert(!KvpLifecycleAcquire(&state));
        assert(KvpLifecycleHalt(&state) == NDIS_STATUS_FAILURE);
        assert(KvpLifecycleRestart(&state) == NDIS_STATUS_FAILURE);
        assert(KvpLifecycleAcknowledgePause(&state) == NDIS_STATUS_SUCCESS);
    }
    assert(KvpLifecycleHalt(&state) == NDIS_STATUS_SUCCESS);
    KvpLifecycleDestroy(&state);
    puts("LAB_ONLY: concurrence des libérations de pause testée");
    return 0;
}
