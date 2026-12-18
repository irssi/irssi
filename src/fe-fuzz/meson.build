# this file is part of irssi

subdir('irc')
subdir('fe-common')

executable(
  'irssi-fuzz',
  files(
    'null-logger.c',
    'irssi.c',
    '../fe-text/module-formats.c',
  ),
  link_with : [
    libconfig_a,
    libcore_a,
    libfuzzer_fe_common_core_a,
  ],
  link_args : [ fuzzer_lib ],
  link_language : fuzzer_link_language,
  include_directories : rootinc,
  implicit_include_directories : false,
  install : true,
  dependencies : dep,
)

executable(
  'server-fuzz',
  files(
    'null-logger.c',
    'server.c',
    '../fe-text/module-formats.c',
  ),
  link_with : [
    libconfig_a,
    libcore_a,
    libfuzzer_fe_common_core_a,
    libirc_core_a,
    libfe_common_irc_a,
    libfe_irc_dcc_a,
    libfe_irc_notifylist_a,
  ],
  link_args : [ fuzzer_lib ],
  link_language : fuzzer_link_language,
  include_directories : rootinc,
  implicit_include_directories : false,
  install : true,
  dependencies : dep,
)

executable(
  'dcc-fuzz',
  files(
    'null-logger.c',
    'dcc-fuzz.c',
    '../fe-text/module-formats.c',
    '../irc/dcc/dcc.c',
    '../irc/dcc/dcc-chat.c',
    '../irc/dcc/dcc-get.c',
    '../irc/dcc/dcc-send.c',
    '../irc/dcc/dcc-queue.c',
    '../irc/dcc/dcc-resume.c',
    '../irc/dcc/dcc-server.c',
    '../irc/dcc/dcc-autoget.c',
  ),
  link_with : [
    libconfig_a,
    libcore_a,
    libfuzzer_fe_common_core_a,
    libirc_core_a,
    libfe_common_irc_a,
    libfe_irc_dcc_a,
    libfe_irc_notifylist_a,
  ],
  link_args : [ fuzzer_lib ],
  link_language : fuzzer_link_language,
  include_directories : rootinc,
  implicit_include_directories : false,
  install : true,
  dependencies : dep,
)

# noinst_headers = files(
#   'null-logger.h',
#   '../fe-text/module-formats.h',
# )
