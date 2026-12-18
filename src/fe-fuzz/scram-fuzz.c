/*
 scram-fuzz.c : irssi

    Copyright (C) 2026 Joseph Bisch

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License along
    with this program; if not, write to the Free Software Foundation, Inc.,
    51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
*/

/*
 Fuzzing rationale and threat model.

 Untrusted input: the AUTHENTICATE payload fragments a malicious IRC
 server sends during SASL negotiation. In production these arrive as
 "AUTHENTICATE <base64>" lines, are reassembled and base64-decoded in
 src/irc/core/sasl.c (sasl_reassemble_incoming), and handed to the SCRAM
 state machine in src/irc/core/scram.c (scram_process) — the parser of the
 server-first message (r=/s=/i= attributes, base64 salt, PBKDF2), the
 server-final message (v= verifier) and the error (e=) path.

 Trusted input (fixed once, never mutated): the SASL username/password and
 the mechanism variant (SCRAM-SHA-1 / SHA-256 / SHA-512) — client-side
 configuration an attacker cannot influence.

 The harness enters at the real trust boundary: the "server incoming"
 signal on a fake server, exactly like server-fuzz, with the connection
 configured for SASL so the "event authenticate" dispatch reaches the
 SCRAM machinery. Byte 0 selects line prefixing as in server-fuzz; byte 1
 selects the mechanism variant; the remaining bytes are \r\n-separated
 IRC lines.
*/

#include <irssi/src/irc/core/module.h>
#include <irssi/src/core/modules-load.h>
#include <irssi/src/fe-text/module-formats.h>
#include <irssi/src/core/levels.h>
#include <irssi/src/fe-common/core/themes.h>
#include <irssi/src/core/core.h>
#include <irssi/src/fe-common/core/fe-common-core.h>
#include <irssi/src/core/args.h>
#include <irssi/src/fe-common/core/printtext.h>
#include <irssi/src/core/misc.h>
#include <irssi/src/core/servers-setup.h>
#include <irssi/src/core/rawlog.h>
#include <irssi/src/core/network-openssl.h>
#include <irssi/src/core/net-sendbuffer.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

#include <irssi/src/irc/core/irc.h>
#include <irssi/src/irc/core/irc-servers.h>
#include <irssi/src/irc/core/irc-channels.h>
#include <irssi/src/irc/core/sasl.h>
#include <irssi/src/fe-fuzz/null-logger.h>

/* irc-core.c */
void irc_core_init(void);
void irc_core_deinit(void);

/* irc-session.c */
void irc_session_init(void);
void irc_session_deinit(void);

/* fe-common-irc.c */
void fe_common_irc_init(void);
void fe_common_irc_deinit(void);

SERVER_REC *server;

static int fuzz_sasl_mechanism;

void event_connected(IRC_SERVER_REC *server, const char *data, const char *from)
{
	char *params, *nick;

	g_return_if_fail(server != NULL);

	params = event_get_params(data, 1, &nick);

	if (g_strcmp0(server->nick, nick) != 0) {
		/* nick changed unexpectedly .. connected via proxy, etc. */
		g_free(server->nick);
		server->nick = g_strdup(nick);
	}

	/* set the server address */
	g_free(server->real_address);
	server->real_address = from == NULL ?
		g_strdup(server->connrec->address) : /* shouldn't happen.. */
		g_strdup(from);

	/* last welcome message found - commands can be sent to server now. */
	server->connected = 1;
	server->real_connect_time = time(NULL);

	/* let the queue send now that we are identified */
	g_get_current_time(&server->wait_cmd);

	if (server->connrec->usermode != NULL) {
		irc_send_cmdv(server, "MODE %s %s", server->nick,
				server->connrec->usermode);
		g_free_not_null(server->wanted_usermode);
		server->wanted_usermode = g_strdup(server->connrec->usermode);
	}

	signal_emit("event connected", 1, server);
	g_free(params);
}

void irc_server_init_bare_minimum(IRC_SERVER_REC *server) {
	server->rawlog = rawlog_create();
	server->isupport = g_hash_table_new((GHashFunc) i_istr_hash, (GCompareFunc) i_istr_equal);

	/* set the standards */
	g_hash_table_insert(server->isupport, g_strdup("CHANMODES"), g_strdup("beI,k,l,imnpst"));
	g_hash_table_insert(server->isupport, g_strdup("PREFIX"), g_strdup("(ohv)@%+"));
}

void test_server() {
	CHAT_PROTOCOL_REC *proto;
	SERVER_CONNECT_REC *conn;
	IRC_SERVER_CONNECT_REC *irc_conn;
	GIOChannel *handle = g_io_channel_unix_new(open("/dev/null", O_RDWR));
	g_io_channel_set_encoding(handle, NULL, NULL);
	g_io_channel_set_close_on_unref(handle, TRUE);

	proto = chat_protocol_find("IRC");
	conn = server_create_conn(proto->id, "localhost", 0, "", "", "user");

	/* trusted SASL client configuration: fixed values, mechanism per input */
	irc_conn = (IRC_SERVER_CONNECT_REC *) conn;
	irc_conn->sasl_mechanism = fuzz_sasl_mechanism;
	irc_conn->sasl_username = g_strdup("fuzzuser");
	irc_conn->sasl_password = g_strdup("fuzzpass");

	server = proto->server_init_connect(conn);
	server->session_reconnect = TRUE;
	g_free(server->tag);
	server->tag = g_strdup("testserver");
	server->handle = net_sendbuffer_create(handle, 0);

	/* we skip some initialisations that would try to send data */
	irc_session_deinit();
	irc_irc_deinit();

	server_connect_finished(server);

	/* make up for the skipped session init */
	irc_server_init_bare_minimum(IRC_SERVER(server));

	irc_irc_init();
	irc_session_init();

	server_connect_unref(conn);
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
	g_log_set_null_logger();
#endif
	core_register_options();
	fe_common_core_register_options();
	/* no args */
	args_execute(0, NULL);
	core_preinit((*argv)[0]);
	core_init();
	irssi_ssl_init();
	irc_core_init();
	fe_common_core_init();
	fe_common_irc_init();
	signal_add("event 001", (SIGNAL_FUNC) event_connected);
	module_register("core", "fe-fuzz");
	rawlog_set_size(1);
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
	gboolean prefixedChoice;
	gchar *copy;
	gchar **lines;
	gchar **head;

	if (size < 2) return 0;

	prefixedChoice = (gboolean)data[0];
	/* trusted mechanism selection: SHA-1 / SHA-256 / SHA-512 */
	fuzz_sasl_mechanism = SASL_MECHANISM_SCRAM_SHA_1 + (data[1] % 3);
	test_server();

	copy = g_strndup((const gchar *)data+2, size-2);
	lines = g_strsplit(copy, "\r\n", -1);
	head = lines;

	for (; *lines != NULL; lines++) {
		gchar *prefixedLine;
		if (prefixedChoice) {
			prefixedLine = g_strdup_printf(":user %s\n", *lines);
		} else {
			prefixedLine = g_strdup_printf("%s\n", *lines);
		}
		server_ref(server);
		signal_emit("server incoming", 2, server, prefixedLine);
		server_unref(server);
		g_free(prefixedLine);
	}

	g_strfreev(head);
	g_free(copy);
	server_disconnect(server);
	/* A SASL failure at 001 time marks the connection lost and queues a
	 * reconnect record (servers-reconnect.c). A real client consumes it
	 * through the main loop or frees it during shutdown; the harness has
	 * neither, so run irssi's own /RMRECONNS cleanup after each
	 * disconnect to release the queued records. */
	signal_emit("command rmreconns", 3, "", server, NULL);
	return 0;
}
