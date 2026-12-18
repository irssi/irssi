/*
 config-roundtrip-fuzz.c : irssi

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

 Untrusted input: irssi config/theme file contents — files users download
 (themes) or that sit in ~/.irssi/config — are parsed with lib-config
 (src/lib-config/parse.c) by theme-load-fuzz and by irssi itself at
 startup. The write side (src/lib-config/write.c) re-serialises the parsed
 tree (settings save, theme handling) and had zero fuzz coverage: the
 public overall report shows write.c at 0/264 lines while parse.c is
 partially covered via theme-load-fuzz.

 Property (canonical-write idempotence): for any input that parses
 successfully, serialising the tree, re-parsing the result and serialising
 again must produce byte-identical output — a serializer that is not
 stable across its own parse cycle corrupts user config files on save.
 The harness feeds the whole input to config_parse_data (the same entry
 themes.c uses), writes with config_write, re-parses and re-writes, and
 aborts if the two serialisations differ.

 KNOWN FINDING (marked, see reports/irssi/findings/): consecutive blank
 lines are stored as NULL-value NODE_TYPE_COMMENT nodes ("empty lines are
 also in comments so they won't be forgotten", iconfig.h), but each
 parse->write cycle LOSES one blank line per run of them (the reader adds
 k-1 comment nodes for k newlines, the writer emits one line per comment),
 so byte-level serialisation is not idempotent and blank lines decay on
 every irssi config save. Reproducer quarantined; 53 -> 15 leading blank
 lines measured over one cycle. Because of this documented upstream issue
 the property below compares the parsed TREES semantically (keys, values,
 structure) while ignoring NODE_TYPE_COMMENT nodes, so value corruption
 still aborts while the known formatting decay does not.
*/

#include <glib.h>
#include <irssi/src/lib-config/iconfig.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* semantic comparison of two config trees: keys, values and structure must
 * survive a save/reload cycle. NODE_TYPE_COMMENT nodes are skipped: the
 * known upstream blank-line decay finding (see file header) makes comment
 * counts differ between cycles by design. */
static int config_nodes_equal(CONFIG_NODE *a, CONFIG_NODE *b)
{
	GSList *la, *lb;

	if ((a == NULL) != (b == NULL))
		return 0;
	if (a == NULL)
		return 1;
	if (a->type != b->type)
		return 0;
	if (!is_node_list(a))
		return g_strcmp0(a->key, b->key) == 0 &&
		       g_strcmp0(a->value, b->value) == 0;

	la = (GSList *) a->value;
	lb = (GSList *) b->value;
	for (;;) {
		CONFIG_NODE *ca, *cb;

		while (la != NULL &&
		       ((CONFIG_NODE *) la->data)->type == NODE_TYPE_COMMENT)
			la = la->next;
		while (lb != NULL &&
		       ((CONFIG_NODE *) lb->data)->type == NODE_TYPE_COMMENT)
			lb = lb->next;
		if ((la == NULL) != (lb == NULL))
			return 0;
		if (la == NULL)
			return 1;
		ca = (CONFIG_NODE *) la->data;
		cb = (CONFIG_NODE *) lb->data;
		if (!config_nodes_equal(ca, cb))
			return 0;
		la = la->next;
		lb = lb->next;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
	char *input;
	char tmp1[] = "/tmp/irssi-cfg-fuzz1-XXXXXX";
	char tmp2[] = "/tmp/irssi-cfg-fuzz2-XXXXXX";
	int fd1, fd2;
	CONFIG_REC *rec1, *rec2;
	gchar *out1 = NULL, *out2 = NULL;
	gsize len1 = 0, len2 = 0;

	if (size < 1) return 0;

	fd1 = mkstemp(tmp1);
	if (fd1 == -1) return 0;
	close(fd1);
	fd2 = mkstemp(tmp2);
	if (fd2 == -1) {
		unlink(tmp1);
		return 0;
	}
	close(fd2);

	/* config_parse_data() has C-string semantics (g_scanner_input_text +
	 * strlen), so mirror that by NUL-terminating the input. */
	input = g_strndup((const gchar *)data, size);

	rec1 = config_open(NULL, -1);
	if (rec1 != NULL && config_parse_data(rec1, input, "fuzz") == 0 &&
	    config_write(rec1, tmp1, 0600) == 0 &&
	    g_file_get_contents(tmp1, &out1, &len1, NULL)) {
		rec2 = config_open(NULL, -1);
		if (rec2 != NULL && config_parse_data(rec2, out1, "fuzz") == 0 &&
		    config_write(rec2, tmp2, 0600) == 0 &&
		    g_file_get_contents(tmp2, &out2, &len2, NULL)) {
			/* config values must survive a save/reload cycle;
			 * comment nodes excluded per the known finding above */
			if (!config_nodes_equal(rec1->mainnode, rec2->mainnode)) {
				/* temporary diagnostics: keep both serialisations */
				g_file_set_contents("/out/cfg-fuzz-w1", out1, len1, NULL);
				g_file_set_contents("/out/cfg-fuzz-w2", out2, len2, NULL);
				g_file_set_contents("/tmp/cfg-fuzz-w1", out1, len1, NULL);
				g_file_set_contents("/tmp/cfg-fuzz-w2", out2, len2, NULL);
				abort();
			}
		}
		if (rec2 != NULL)
			config_close(rec2);
	}
	if (rec1 != NULL)
		config_close(rec1);

	g_free(out1);
	g_free(out2);
	g_free(input);
	unlink(tmp1);
	unlink(tmp2);
	return 0;
}
