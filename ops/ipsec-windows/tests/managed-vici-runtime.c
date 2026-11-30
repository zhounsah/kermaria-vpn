#include <assert.h>
#include <stdio.h>

#include "vici_kvp_lease.h"
#include "libvici.h"

static void drop_plain(void *data, ip_packet_t *packet, uint32_t spi, uint32_t reqid)
{
	(void)data;
	(void)spi;
	(void)reqid;
	packet->destroy(packet);
}

static void drop_esp(void *data, esp_packet_t *packet, uint32_t spi, uint32_t reqid)
{
	(void)data;
	(void)spi;
	(void)reqid;
	packet->destroy(packet);
}

static void expect(vici_conn_t *connection, vici_req_t *request, char *generation)
{
	vici_res_t *response = vici_submit(request, connection);

	assert(response);
	assert(streq(vici_find_str(response, "absent", "success"), generation ? "yes" : "no"));
	if (generation)
	{
		assert(streq(vici_find_str(response, "absent", "generation"), generation));
	}
	else
	{
		assert(!vici_find_str(response, NULL, "generation"));
	}
	vici_free_res(response);
}

static vici_req_t *arm(char *generation, uint32_t spi_out, uint32_t peer)
{
	vici_req_t *request = vici_begin("kvp-arm-ikev2");

	vici_add_key_valuef(request, "generation", "%s", generation);
	vici_add_key_valuef(request, "duration-ms", "5000");
	vici_add_key_valuef(request, "client-ipv4", "%u", 0x0afeFd42U);
	vici_add_key_valuef(request, "reqid", "10");
	vici_add_key_valuef(request, "spi-in", "41");
	vici_add_key_valuef(request, "spi-out", "%u", spi_out);
	vici_add_key_valuef(request, "local-ipv4", "%u", 0x0afefd01U);
	vici_add_key_valuef(request, "peer-ipv4", "%u", peer);
	return request;
}

static vici_req_t *disarm(char *generation)
{
	vici_req_t *request = vici_begin("kvp-disarm-ikev2");

	vici_add_key_valuef(request, "generation", "%s", generation);
	return request;
}

static void install_sas(void)
{
	host_t *local = host_create_from_string("10.254.253.1", 4500);
	host_t *peer = host_create_from_string("10.254.253.2", 4500);
	uint8_t material[20] = { 1, 2, 3, 4 };
	chunk_t key = chunk_create(material, sizeof(material));
	lifetime_cfg_t lifetime = {0};
	mark_t mark = {0};

	assert(local && peer);
	assert(ipsec->sas->add_sa(ipsec->sas, peer, local, htonl(41), IPPROTO_ESP, 10,
		mark, 0, &lifetime, ENCR_AES_GCM_ICV16, key, AUTH_UNDEFINED, chunk_empty,
		MODE_TUNNEL, IPCOMP_NONE, 0, FALSE, TRUE, FALSE, TRUE, FALSE) == SUCCESS);
	material[0] = 5;
	assert(ipsec->sas->add_sa(ipsec->sas, local, peer, htonl(51), IPPROTO_ESP, 10,
		mark, 0, &lifetime, ENCR_AES_GCM_ICV16, key, AUTH_UNDEFINED, chunk_empty,
		MODE_TUNNEL, IPCOMP_NONE, 0, FALSE, TRUE, FALSE, FALSE, FALSE) == SUCCESS);
	local->destroy(local);
	peer->destroy(peer);
}

int main(int argc, char **argv)
{
	vici_dispatcher_t *dispatcher;
	vici_kvp_lease_t *bridge;
	vici_conn_t *connection;
	vici_req_t *request;
	ipsec_processor_t *processor;
	bool external_disarm;
	const uint32_t peer = 0x0afefd02;

	assert((argc == 2 || (argc == 3 && streq(argv[2], "--external-disarm"))) &&
		   strpfx(argv[1], "unix://"));
	external_disarm = argc == 3;
	vici_init();
	assert(lib->plugins->load(lib->plugins, "openssl nonce"));
	assert(libipsec_init_managed());
	processor = ipsec->processor;
	assert(processor->register_inbound_sa(processor, drop_plain, NULL));
	assert(processor->register_managed_sender(processor, drop_esp, NULL));
	lib->processor->set_threads(lib->processor, 8);
	dispatcher = vici_dispatcher_create(argv[1]);
	assert(dispatcher);
	assert(!vici_kvp_lease_create(dispatcher, ipsec, "tcp://127.0.0.1:4501"));
	bridge = vici_kvp_lease_create(dispatcher, ipsec, argv[1]);
	assert(bridge);
	connection = vici_connect(argv[1]);
	assert(connection);

	expect(connection, arm("1", 51, peer), NULL);
	install_sas();
	expect(connection, arm("01", 51, peer), NULL);
	expect(connection, arm("1", 52, peer), NULL);
	expect(connection, arm("1", 51, peer + 1), NULL);
	request = arm("1", 51, peer);
	vici_add_key_valuef(request, "reqid", "10");
	expect(connection, request, NULL);
	expect(connection, arm("1", 51, peer), "1");
	expect(connection, arm("2", 51, peer), "2");
	expect(connection, disarm("1"), NULL);
	if (external_disarm)
	{
		char result[16];

		puts("READY external disarm generation 2");
		fflush(stdout);
		assert(fgets(result, sizeof(result), stdin) && streq(result, "ok\n"));
	}
	else
	{
		expect(connection, disarm("2"), "2");
	}
	expect(connection, arm("2", 51, peer), NULL);

	vici_disconnect(connection);
	vici_kvp_lease_destroy(bridge);
	lib->processor->cancel(lib->processor);
	dispatcher->destroy(dispatcher);
	libipsec_deinit();
	vici_deinit();
	puts("PASS native Windows VICI arm/rearm/revoke, exact installed SA, invalid and replayed generations.");
	return 0;
}
