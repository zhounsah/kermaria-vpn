#include <assert.h>
#include <stdio.h>

#include "ipsec.h"
#include <threading/semaphore.h>

typedef struct {
	semaphore_t *in, *out;
	esp_context_t *peer_receiver;
} fixture_t;

static void assert_udp_payload(ip_packet_t *packet)
{
	chunk_t wanted = chunk_from_str("wanted");
	chunk_t payload = packet->get_payload(packet);

	assert(packet->get_next_header(packet) == IPPROTO_UDP);
	assert(payload.len == wanted.len + 8);
	assert(chunk_equals(chunk_skip(payload, 8), wanted));
}

static void receive_plain(void *data, ip_packet_t *packet, uint32_t spi, uint32_t reqid)
{
	fixture_t *fixture = data;

	assert(spi == 41 && reqid == 10);
	assert_udp_payload(packet);
	packet->destroy(packet);
	fixture->in->post(fixture->in);
}

static void receive_esp(void *data, esp_packet_t *packet, uint32_t spi, uint32_t reqid)
{
	fixture_t *fixture = data;
	packet_t *raw = &packet->packet;
	esp_packet_t *received = esp_packet_create_from_packet(raw->clone(raw));
	uint32_t actual;

	assert(spi == 51 && reqid == 10);
	assert(received->parse_header(received, &actual) && ntohl(actual) == spi);
	assert(received->decrypt(received, fixture->peer_receiver) == SUCCESS);
	assert_udp_payload(received->get_payload(received));
	received->destroy(received);
	packet->destroy(packet);
	fixture->out->post(fixture->out);
}

static esp_packet_t *esp_from_peer(host_t *outer_peer, host_t *outer_local,
	host_t *from, host_t *to, esp_context_t *sender, char *text)
{
	ip_packet_t *plain = ip_packet_create_udp_from_data(from, to, chunk_from_str(text));
	esp_packet_t *encrypted = esp_packet_create_from_payload(outer_peer->clone(outer_peer),
		outer_local->clone(outer_local), plain);
	packet_t *wire = &encrypted->packet;
	esp_packet_t *result;

	assert(encrypted->encrypt(encrypted, sender, htonl(41)) == SUCCESS);
	result = esp_packet_create_from_packet(wire->clone(wire));
	encrypted->destroy(encrypted);
	return result;
}

static void exercise_esp(ipsec_processor_t *processor, uint32_t client)
{
	/* Local fixture only. No network sockets or external peers. */
	uint8_t in_material[20] = { 0x01, 0x02, 0x03, 0x04 };
	uint8_t out_material[20] = { 0x11, 0x12, 0x13, 0x14 };
	chunk_t in_key = chunk_create(in_material, sizeof(in_material));
	chunk_t out_key = chunk_create(out_material, sizeof(out_material));
	lifetime_cfg_t lifetime = {0};
	mark_t mark = {0};
	ipsec_sa_cfg_t cfg = { .mode = MODE_TUNNEL, .reqid = 10, .policy_count = 1, .esp.use = TRUE };
	host_t *outer_local = host_create_from_string("192.0.2.1", 4500);
	host_t *outer_peer = host_create_from_string("192.0.2.2", 4500);
	host_t *inside = host_create_from_string("10.211.0.1", 9000);
	host_t *assigned = host_create_from_string("10.254.253.66", 9001);
	host_t *other = host_create_from_string("10.254.253.67", 9001);
	traffic_selector_t *server_ts = traffic_selector_create_from_cidr("10.211.0.1/32", 0, 0, 65535);
	traffic_selector_t *client_ts = traffic_selector_create_from_cidr("10.254.253.0/24", 0, 0, 65535);
	esp_context_t *sender = esp_context_create(ENCR_AES_GCM_ICV16, in_key, AUTH_UNDEFINED, chunk_empty, FALSE);
	fixture_t fixture = { semaphore_create(0), semaphore_create(0),
		esp_context_create(ENCR_AES_GCM_ICV16, out_key, AUTH_UNDEFINED, chunk_empty, TRUE) };

	assert(sender && fixture.peer_receiver && server_ts && client_ts);
	assert(ipsec->sas->add_sa(ipsec->sas, outer_peer, outer_local, htonl(41), IPPROTO_ESP, 10,
		mark, 0, &lifetime, ENCR_AES_GCM_ICV16, in_key, AUTH_UNDEFINED, chunk_empty,
		MODE_TUNNEL, IPCOMP_NONE, 0, FALSE, TRUE, FALSE, TRUE, FALSE) == SUCCESS);
	assert(ipsec->sas->add_sa(ipsec->sas, outer_local, outer_peer, htonl(51), IPPROTO_ESP, 10,
		mark, 0, &lifetime, ENCR_AES_GCM_ICV16, out_key, AUTH_UNDEFINED, chunk_empty,
		MODE_TUNNEL, IPCOMP_NONE, 0, FALSE, TRUE, FALSE, FALSE, FALSE) == SUCCESS);
	assert(ipsec->policies->add_policy(ipsec->policies, outer_peer, outer_local, client_ts, server_ts,
		POLICY_IN, POLICY_IPSEC, &cfg, mark, POLICY_PRIORITY_DEFAULT) == SUCCESS);
	assert(ipsec->policies->add_policy(ipsec->policies, outer_local, outer_peer, server_ts, client_ts,
		POLICY_OUT, POLICY_IPSEC, &cfg, mark, POLICY_PRIORITY_DEFAULT) == SUCCESS);
	assert(processor->register_inbound_sa(processor, receive_plain, &fixture));
	assert(processor->register_managed_sender(processor, receive_esp, &fixture));
	assert(processor->set_managed_lease(processor, 3, 10000, client, 10, 41, 51));
	processor->queue_inbound(processor, esp_from_peer(outer_peer, outer_local, assigned, inside, sender, "stale"));
	processor->queue_outbound(processor, ip_packet_create_udp_from_data(inside, assigned, chunk_from_str("stale")));
	assert(processor->set_managed_lease(processor, 4, 10000, client, 10, 41, 51));
	processor->queue_inbound(processor, esp_from_peer(outer_peer, outer_local, other, inside, sender, "forbidden"));
	processor->queue_inbound(processor, esp_from_peer(outer_peer, outer_local, assigned, inside, sender, "wanted"));
	processor->queue_outbound(processor, ip_packet_create_udp_from_data(inside, other, chunk_from_str("forbidden")));
	processor->queue_outbound(processor, ip_packet_create_udp_from_data(inside, assigned, chunk_from_str("wanted")));
	lib->processor->set_threads(lib->processor, 4);
	assert(!fixture.in->timed_wait(fixture.in, 3000));
	assert(!fixture.out->timed_wait(fixture.out, 3000));
	assert(processor->clear_managed_lease(processor, 4));
	processor->queue_inbound(processor, esp_from_peer(outer_peer, outer_local, assigned, inside, sender, "revoked"));
	processor->queue_outbound(processor, ip_packet_create_udp_from_data(inside, assigned, chunk_from_str("revoked")));
	assert(fixture.in->timed_wait(fixture.in, 100));
	assert(fixture.out->timed_wait(fixture.out, 100));
	lib->processor->set_threads(lib->processor, 0);
	lib->processor->cancel(lib->processor);
	processor->unregister_managed_sender(processor, receive_esp, &fixture);
	processor->unregister_inbound_sa(processor, receive_plain, &fixture);

	fixture.in->destroy(fixture.in);
	fixture.out->destroy(fixture.out);
	fixture.peer_receiver->destroy(fixture.peer_receiver);
	sender->destroy(sender);
	server_ts->destroy(server_ts);
	client_ts->destroy(client_ts);
	outer_local->destroy(outer_local);
	outer_peer->destroy(outer_peer);
	inside->destroy(inside);
	assigned->destroy(assigned);
	other->destroy(other);
	puts("PASS linked Windows libipsec authenticated ESP both ways, stale queue, wrong client and revocation.");
}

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

int main(void)
{
	ipsec_processor_t *processor;
	const uint32_t client = 0x0afefd42;

	assert(library_init(NULL, "kvp-managed-ipsec-proof"));
	assert(libipsec_init());
	processor = ipsec->processor;
	assert(!processor->register_managed_sender(processor, drop_esp, NULL));
	assert(!processor->set_managed_lease(processor, 1, 5000, client, 10, 40, 50));
	assert(!libipsec_init_managed());
	lib->processor->cancel(lib->processor);
	libipsec_deinit();
	library_deinit();

	assert(library_init(NULL, "kvp-managed-ipsec-proof"));
	assert(lib->plugins->load(lib->plugins, "openssl nonce"));
	assert(libipsec_init_managed());
	processor = ipsec->processor;
	assert(!processor->set_managed_lease(processor, 1, 5000, client, 10, 40, 50));
	assert(processor->register_inbound_sa(processor, drop_plain, NULL));
	assert(!processor->set_managed_lease(processor, 1, 5000, client, 10, 40, 50));
	assert(processor->register_managed_sender(processor, drop_esp, NULL));
	assert(!processor->register_managed_sender(processor, drop_esp, NULL));
	assert(processor->set_managed_lease(processor, 1, 5000, client, 10, 40, 50));
	assert(processor->set_managed_lease(processor, 2, 5000, client, 10, 41, 51));
	assert(!processor->clear_managed_lease(processor, 1));
	assert(processor->clear_managed_lease(processor, 2));
	assert(!processor->set_managed_lease(processor, 2, 5000, client, 10, 41, 51));
	processor->unregister_managed_sender(processor, drop_esp, NULL);
	assert(!processor->set_managed_lease(processor, 3, 5000, client, 10, 41, 51));
	processor->unregister_inbound_sa(processor, drop_plain, NULL);
	exercise_esp(processor, client);

	libipsec_deinit();
	library_deinit();
	puts("PASS linked Windows libipsec managed lease lifecycle.");
	return 0;
}
