# this file is part of irssi

executable(
  'config-roundtrip-fuzz',
  files(
    'config-roundtrip-fuzz.c',
  ),
  link_with : [
    libconfig_a,
  ],
  link_args : [ fuzzer_lib ],
  link_language : fuzzer_link_language,
  include_directories : rootinc,
  implicit_include_directories : false,
  install : true,
  dependencies : dep,
)
