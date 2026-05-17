/* SPDX-License-Identifier: MPL-2.0 */

#ifdef ZMQ_USE_FUZZING_ENGINE
#include <fuzzer/FuzzedDataProvider.h>
#endif

#include <string.h>

#include "testutil.hpp"
#include "testutil_unity.hpp"

//  Test that the ZMTP engine and the per-socket-type protocol handling cope
//  with malformed traffic sent by a peer that has *completed* the NULL
//  handshake. The existing test_bind_null_fuzzer requires the fuzzer to
//  rediscover a valid 64-byte greeting and READY command before any
//  post-handshake code is reached, which almost never happens. Here the
//  harness performs a correct ZMTP 3.1 NULL handshake itself and then streams
//  the fuzzer-controlled bytes as the post-handshake wire protocol, so the
//  v2/v3 decoder, command processing (SUBSCRIBE/CANCEL/PING) and the
//  socket-type specific routing are exercised directly. This models a
//  malicious authenticated peer, which is a real security boundary
//  (e.g. CVE-2014-9721, CVE-2019-13132).
//  https://rfc.zeromq.org/spec/37/

//  A peer socket type that is protocol-compatible with the given server type,
//  so the handshake's socket-type validation succeeds and message routing is
//  reached.
static const char *peer_type_for (int server_type_)
{
    switch (server_type_) {
        case ZMQ_ROUTER:
            return "DEALER";
        case ZMQ_DEALER:
            return "DEALER";
        case ZMQ_REP:
            return "REQ";
        case ZMQ_PULL:
            return "PUSH";
        case ZMQ_XPUB:
            return "SUB";
        case ZMQ_XSUB:
            return "PUB";
        case ZMQ_PAIR:
            return "PAIR";
        default:
            return "DEALER";
    }
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
    static const int server_types[] = {ZMQ_ROUTER, ZMQ_XPUB, ZMQ_XSUB,
                                        ZMQ_PULL,   ZMQ_REP,  ZMQ_PAIR,
                                        ZMQ_DEALER};
    int server_type = server_types[0];
    if (size > 0) {
        server_type =
          server_types[data[0] % (sizeof (server_types) / sizeof (int))];
        ++data;
        --size;
    }
    const char *peer_type = peer_type_for (server_type);
    const size_t peer_type_len = strlen (peer_type);

    setup_test_context ();
    char my_endpoint[MAX_SOCKET_STRING];
    void *server = test_context_socket (server_type);
    //  As per API by default there's no limit to the size of a message,
    //  but the sanitizer allocator will barf over a gig or so
    int64_t max_msg_size = 64 * 1024 * 1024;
    TEST_ASSERT_SUCCESS_ERRNO (
      zmq_setsockopt (server, ZMQ_MAXMSGSIZE, &max_msg_size, sizeof (int64_t)));
    bind_loopback_ipv4 (server, my_endpoint, sizeof (my_endpoint));
    fd_t client = connect_socket (my_endpoint);

    //  Valid ZMTP 3.1 greeting announcing the NULL mechanism.
    uint8_t greeting[64];
    memset (greeting, 0, sizeof (greeting));
    greeting[0] = 0xff;
    greeting[9] = 0x7f;
    greeting[10] = 3;  //  version major
    greeting[11] = 1;  //  version minor
    memcpy (greeting + 12, "NULL", 4);
    //  greeting[32] (as-server) and the 31-byte filler stay zero.

    //  Valid NULL-mechanism READY command announcing a compatible socket
    //  type, so the peer passes the handshake's socket-type validation.
    uint8_t ready[64];
    size_t n = 0;
    uint8_t body[64];
    size_t b = 0;
    body[b++] = 5;
    memcpy (body + b, "READY", 5);
    b += 5;
    body[b++] = 11;
    memcpy (body + b, "Socket-Type", 11);
    b += 11;
    body[b++] = 0;
    body[b++] = 0;
    body[b++] = 0;
    body[b++] = (uint8_t) peer_type_len;
    memcpy (body + b, peer_type, peer_type_len);
    b += peer_type_len;
    ready[n++] = 0x04;  //  command flag, short frame
    ready[n++] = (uint8_t) b;
    memcpy (ready + n, body, b);
    n += b;

    uint8_t buf[256];
    send (client, greeting, sizeof (greeting), MSG_NOSIGNAL);
    recv (client, buf, 64, 0);
    send (client, ready, n, MSG_NOSIGNAL);
    recv (client, buf, sizeof (buf), MSG_DONTWAIT);
    msleep (200);

    //  Deterministically exercise the post-handshake wire protocol so the
    //  v2/v3 decoder, message reassembly and command processing are covered
    //  on every run regardless of how few iterations the (necessarily slow,
    //  socket-bound) harness manages: a short message, a two-part message, a
    //  long-size-encoded frame and a PING command (the engine answers PONG).
    static const uint8_t short_msg[] = {0x00, 0x05, 'h', 'e', 'l', 'l', 'o'};
    static const uint8_t multipart[] = {0x01, 0x03, 'a',  'b', 'c',
                                        0x00, 0x03, 'd',  'e', 'f'};
    //  Long frame: 0x02 flag, 8-byte big-endian size (= 2), then the body.
    uint8_t long_msg[11];
    long_msg[0] = 0x02;
    memset (long_msg + 1, 0, 7);
    long_msg[8] = 0x02;  //  low byte of the 8-byte size
    long_msg[9] = 'L';
    long_msg[10] = 'M';
    static const uint8_t ping[] = {0x04, 0x07, 0x04, 'P', 'I',
                                   'N',  'G',  0x00, 0x10};
    send (client, short_msg, sizeof (short_msg), MSG_NOSIGNAL);
    send (client, multipart, sizeof (multipart), MSG_NOSIGNAL);
    send (client, long_msg, sizeof (long_msg), MSG_NOSIGNAL);
    send (client, ping, sizeof (ping), MSG_NOSIGNAL);
    //  For (X)PUB/(X)SUB also drive a SUBSCRIBE then CANCEL command, which
    //  reaches the xpub/xsub subscription trie (mtrie / radix_tree).
    if (server_type == ZMQ_XPUB || server_type == ZMQ_XSUB) {
        static const uint8_t sub[] = {0x04, 0x0b, 0x09, 'S', 'U', 'B', 'S',
                                      'C',  'R',  'I',  'B', 'E', 'x'};
        static const uint8_t cancel[] = {0x04, 0x08, 0x06, 'C', 'A',
                                         'N',  'C',  'E',  'L', 'x'};
        send (client, sub, sizeof (sub), MSG_NOSIGNAL);
        send (client, cancel, sizeof (cancel), MSG_NOSIGNAL);
    }
    recv (client, buf, sizeof (buf), MSG_DONTWAIT);
    msleep (50);

    //  Everything the fuzzer controls is now fed in as post-handshake ZMTP
    //  wire traffic, exploring malformed framing/commands.
    for (ssize_t sent = 0; size > 0 && (sent != -1 || errno == EINTR);
         size -= sent > 0 ? sent : 0, data += sent > 0 ? sent : 0)
        sent = send (client, (const char *) data, size, MSG_NOSIGNAL);
    msleep (50);

    //  Drain whatever the server managed to decode.
    zmq_msg_t msg;
    zmq_msg_init (&msg);
    while (-1 != zmq_msg_recv (&msg, server, ZMQ_DONTWAIT)) {
        zmq_msg_close (&msg);
        zmq_msg_init (&msg);
    }
    zmq_msg_close (&msg);

    close (client);
    test_context_socket_close_zero_linger (server);
    teardown_test_context ();

    return 0;
}

#ifndef ZMQ_USE_FUZZING_ENGINE
void test_bind_zmtp_fuzzer ()
{
    uint8_t **data;
    size_t *len, num_cases = 0;
    if (fuzzer_corpus_encode (
          "tests/libzmq-fuzz-corpora/test_bind_zmtp_fuzzer_seed_corpus", &data,
          &len, &num_cases)
        != 0)
        exit (77);

    while (num_cases-- > 0) {
        TEST_ASSERT_SUCCESS_ERRNO (
          LLVMFuzzerTestOneInput (data[num_cases], len[num_cases]));
        free (data[num_cases]);
    }

    free (data);
    free (len);
}

int main (int argc, char **argv)
{
    LIBZMQ_UNUSED (argc);
    LIBZMQ_UNUSED (argv);

    setup_test_environment ();

    UNITY_BEGIN ();
    RUN_TEST (test_bind_zmtp_fuzzer);

    return UNITY_END ();
}
#endif
