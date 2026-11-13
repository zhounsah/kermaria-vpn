#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/adapter_model" "$dir/ipc_frame" "$dir/ndis_queue" "$dir/ndis_oid" "$dir/ndis_resources" "$dir/ndis_send" "$dir/ndis_attributes" "$dir/ndis_receive" "$dir/ndis_lifecycle" "$dir/ndis_datapath" "$dir/ndis_lifecycle_concurrency" "$dir/ndis_queue_close" "$dir/ndis_queue_mutation" "$dir/identity_mac" "$dir/registry_mac" "$dir/link_admission"; rmdir "$dir"' EXIT
for test in adapter_model ipc_frame; do
    "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined \
        -I "$root/prototype" "$root/prototype/frame_queue.c" \
        "$root/prototype/$test.c" "$root/tests/${test}_test.c" -o "$dir/$test"
    "$dir/$test"
done
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_FAILURE_INJECTION -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" "$root/ndis_queue_lab.c" \
    "$root/tests/ndis_queue_test.c" -o "$dir/ndis_queue"
"$dir/ndis_queue"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" "$root/ndis_oid_lab.c" \
    "$root/tests/ndis_oid_test.c" -o "$dir/ndis_oid"
"$dir/ndis_oid"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_FAILURE_INJECTION -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" "$root/ndis_queue_lab.c" "$root/ndis_oid_lab.c" \
    "$root/ndis_lifecycle_lab.c" "$root/ndis_resources_lab.c" "$root/tests/ndis_resources_test.c" -o "$dir/ndis_resources"
"$dir/ndis_resources"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" "$root/ndis_queue_lab.c" "$root/ndis_send_lab.c" \
    "$root/tests/ndis_send_test.c" -o "$dir/ndis_send"
"$dir/ndis_send"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" "$root/ndis_attributes_lab.c" \
    "$root/tests/ndis_attributes_test.c" -o "$dir/ndis_attributes"
"$dir/ndis_attributes"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_RX -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" "$root/ndis_receive_lab.c" \
    "$root/tests/ndis_receive_test.c" -o "$dir/ndis_receive"
"$dir/ndis_receive"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" "$root/ndis_lifecycle_lab.c" \
    "$root/tests/ndis_lifecycle_test.c" -o "$dir/ndis_lifecycle"
"$dir/ndis_lifecycle"

"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" "$root/ndis_lifecycle_lab.c" "$root/ndis_oid_lab.c" \
    "$root/ndis_datapath_lab.c" "$root/tests/ndis_datapath_test.c" -o "$dir/ndis_datapath"
"$dir/ndis_datapath"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" "$root/ndis_lifecycle_lab.c" \
    "$root/tests/ndis_lifecycle_concurrency_test.c" -o "$dir/ndis_lifecycle_concurrency"
"$dir/ndis_lifecycle_concurrency"

"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_QUEUE_HOOK -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" "$root/ndis_queue_lab.c" \
    "$root/tests/ndis_queue_close_test.c" -o "$dir/ndis_queue_close"
"$dir/ndis_queue_close"

"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_QUEUE_HOOK -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" "$root/ndis_queue_lab.c" \
    "$root/tests/adversarial_tx_chain_mutation_test.c" -o "$dir/ndis_queue_mutation"
"$dir/ndis_queue_mutation"

"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" "$root/kvp_link_admission_lab.c" \
    "$root/tests/kvp_link_admission_test.c" -o "$dir/link_admission"
"$dir/link_admission"

"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
    -I "$root/tests/ownership_stubs" -I "$root" "$root/kvp_instance_registry_lab.c" \
    "$root/tests/instance_registry_mac_policy_test.c" -o "$dir/registry_mac"
"$dir/registry_mac"

"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined \
    -I "$root" "$root/identity_policy_lab.c" \
    "$root/tests/identity_policy_test.c" -o "$dir/identity_mac"
"$dir/identity_mac"

# Persistent MAC policy regression: actual NDIS identity source with fake registry.
sh "$root/tests/test_ndis_identity_persistence.sh"
