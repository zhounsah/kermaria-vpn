#include <assert.h>
#include <stdio.h>

#include "ipsec_managed_lease.h"

int main(void)
{
	ipsec_managed_lease_t lease = {0};
	const uint32_t client = 0x0afefd42;

	assert(!ipsec_managed_permits(&lease, 0, 100, client, 4, 31, true));
	assert(!ipsec_managed_set(&lease, 100, 1, 0, client, 4, 31, 41));
	assert(!ipsec_managed_set(&lease, 100, 1, 120001, client, 4, 31, 41));
	assert(!ipsec_managed_set(&lease, 100, 1, 10, client, 0, 31, 41));
	assert(!ipsec_managed_set(&lease, 100, 1, 10, client, 4, 0, 41));
	assert(ipsec_managed_set(&lease, 100, 1, 10, client, 4, 31, 41));
	assert(ipsec_managed_permits(&lease, 1, 109, client, 4, 31, true));
	assert(ipsec_managed_permits(&lease, 1, 109, client, 4, 41, false));
	assert(!ipsec_managed_permits(&lease, 1, 109, client, 4, 31, false));
	assert(!ipsec_managed_permits(&lease, 1, 109, client, 4, 41, true));
	assert(!ipsec_managed_permits(&lease, 1, 109, client + 1, 4, 31, true));
	assert(!ipsec_managed_permits(&lease, 1, 109, client, 5, 41, false));
	assert(!ipsec_managed_permits(&lease, 1, 110, client, 4, 31, true));
	assert(!ipsec_managed_set(&lease, 110, 1, 10, client, 4, 31, 41));

	assert(ipsec_managed_set(&lease, 110, 2, 20, client, 5, 32, 42));
	assert(!ipsec_managed_clear(&lease, 1));
	assert(!ipsec_managed_permits(&lease, 1, 111, client, 5, 32, true));
	assert(!ipsec_managed_permits(&lease, 2, 111, client, 4, 41, false));
	assert(ipsec_managed_permits(&lease, 2, 111, client, 5, 42, false));
	assert(ipsec_managed_clear(&lease, 2));
	assert(!ipsec_managed_permits(&lease, 2, 111, client, 5, 42, false));
	assert(!ipsec_managed_set(&lease, 111, 2, 10, client, 5, 32, 42));
	assert(ipsec_managed_set(&lease, 112, 3, 10, client, 5, 32, 42));
	assert(!ipsec_managed_permits(&lease, 2, 113, client, 5, 42, false));
	assert(!ipsec_managed_permits(&lease, 2, 113, client, 5, 32, true));
	assert(ipsec_managed_permits(&lease, 3, 113, client, 5, 32, true));
	assert(!ipsec_managed_set(&lease, UINT64_MAX - 5, 4, 10, client, 5, 32, 42));
	assert(ipsec_managed_permits(&lease, 3, 113, client, 5, 42, false));

	puts("PASS 28 managed IPsec lease state checks.");
	return 0;
}
