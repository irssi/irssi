# this file is part of irssi
executable(
  'theme-load-fuzz',
  files(
    '../../null-logger.c',
    'theme-load.c',
    '../../../fe-text/module-formats.c',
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
  'completion-fuzz',
  files(
    '../../null-logger.c',
    'completion-fuzz.c',
    '../../../fe-text/module-formats.c',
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
#   '../../../fe-text/module-formats.h',
# )
