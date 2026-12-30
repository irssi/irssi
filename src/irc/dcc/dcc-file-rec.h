#include <irssi/src/irc/dcc/dcc-rec.h>

uoff_t size, skipped; /* file size / skipped at start */
int fhandle; /* file handle */
int queue; /* queue number */

/* counter buffer */
char count_buf[8];
int count_pos;
