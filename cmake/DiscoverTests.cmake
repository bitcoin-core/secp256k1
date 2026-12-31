function(secp256k1_discover_tests target)
  cmake_parse_arguments(PARSE_ARGV 1 arg "" "PREFIX" "LABELS")

  set(discovery_args --list_tests)
  set(discovery_match "^\t\\[ *[0-9]+\\] ([^ ].*)$")

  if(CMAKE_VERSION VERSION_GREATER_EQUAL "4.4")
    discover_tests(COMMAND ${target}
      DISCOVERY_ARGS ${discovery_args}
      DISCOVERY_MATCH "${discovery_match}"
      TEST_NAME "${arg_PREFIX}\\1"
      TEST_ARGS "--target=\\1" --log=1
      TEST_PROPERTIES LABELS "${arg_LABELS}"
    )
    return()
  endif()

  # Compatibility implementation for CMake versions prior to 4.4.
  set(file_base ${CMAKE_CURRENT_BINARY_DIR}/${target})
  set(include_file ${file_base}_include.cmake)

  string(CONCAT include_content
    "set(runner   [[$<TARGET_FILE:${target}>]])\n"
    "set(launcher [[$<TARGET_PROPERTY:${target},TEST_LAUNCHER>]])\n"
    "set(emulator [[$<$<BOOL:${CMAKE_CROSSCOMPILING}>:$<TARGET_PROPERTY:${target},CROSSCOMPILING_EMULATOR>>]])\n"
    "\n"
    "execute_process(\n"
    "  COMMAND \${launcher} \${emulator} \${runner} ${discovery_args}\n"
    "  OUTPUT_VARIABLE output OUTPUT_STRIP_TRAILING_WHITESPACE\n"
    "  ERROR_VARIABLE  output ERROR_STRIP_TRAILING_WHITESPACE\n"
    "  RESULT_VARIABLE result\n"
    ")\n"
    "\n"
    "if(NOT result EQUAL 0)\n"
    "  add_test([[${target}_DISCOVERY_FAILURE]] \${launcher} \${emulator} \${runner} ${discovery_args})\n"
    "else()\n"
    "  string(REPLACE \"\\n\" \";\" lines \"\${output}\")\n"
    "  foreach(line IN LISTS lines)\n"
    "    if(line MATCHES [==[${discovery_match}]==])\n"
    "      string(CONCAT test_name [==[${arg_PREFIX}]==] \"\${CMAKE_MATCH_1}\")\n"
    "      add_test(\"\${test_name}\" \${launcher} \${emulator} \${runner} \"--target=\${CMAKE_MATCH_1}\" --log=1)\n"
    "      set_tests_properties(\"\${test_name}\" PROPERTIES LABELS [==[${arg_LABELS}]==])\n"
    "    endif()\n"
    "  endforeach()\n"
    "endif()\n"
  )

  get_property(is_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
  if(is_multi_config)
    file(GENERATE
      OUTPUT ${file_base}_include-$<CONFIG>.cmake
      CONTENT "${include_content}"
    )
    file(WRITE ${include_file}
      "include(\"${file_base}_include-\${CTEST_CONFIGURATION_TYPE}.cmake\")"
    )
  else()
    file(GENERATE
      OUTPUT ${include_file}
      CONTENT "${include_content}"
    )
  endif()

  set_property(DIRECTORY APPEND PROPERTY TEST_INCLUDE_FILES ${include_file})
endfunction()
