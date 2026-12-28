# Unit + integration tests — GoogleTest harness.

include(GoogleTest)

add_executable(test_round_trip_pki test_round_trip_pki.cpp)
target_link_libraries(test_round_trip_pki PRIVATE v2xpki-codecs GTest::gtest_main)
target_compile_features(test_round_trip_pki PRIVATE cxx_std_17)
gtest_discover_tests(test_round_trip_pki TEST_PREFIX pki_codecs.)

add_executable(test_crypto_ec test_crypto_ec.cpp)
target_link_libraries(test_crypto_ec PRIVATE v2xpki-crypto GTest::gtest_main)
gtest_discover_tests(test_crypto_ec TEST_PREFIX pki.)

add_executable(test_key_store test_key_store.cpp)
target_link_libraries(test_key_store PRIVATE v2xpki-crypto GTest::gtest_main)
gtest_discover_tests(test_key_store TEST_PREFIX pki.)

if(V2XPKI_BUILD_TOOLS)
    add_executable(test_key_pem test_key_pem.cpp
        ${PROJECT_SOURCE_DIR}/tools/pki-provisioner/key_pem.cpp)
    target_include_directories(test_key_pem PRIVATE ${PROJECT_SOURCE_DIR}/tools)
    target_link_libraries(test_key_pem PRIVATE v2xpki-crypto GTest::gtest_main)
    gtest_discover_tests(test_key_pem TEST_PREFIX pki.)

    add_executable(test_provisioner_schedule test_provisioner_schedule.cpp
        ${PROJECT_SOURCE_DIR}/tools/pki-provisioner/schedule.cpp)
    target_include_directories(test_provisioner_schedule PRIVATE ${PROJECT_SOURCE_DIR}/tools)
    target_link_libraries(test_provisioner_schedule PRIVATE GTest::gtest_main)
    target_compile_features(test_provisioner_schedule PRIVATE cxx_std_17)
    gtest_discover_tests(test_provisioner_schedule TEST_PREFIX pki.)

    add_executable(test_provisioner_psids test_provisioner_psids.cpp
        ${PROJECT_SOURCE_DIR}/tools/pki-provisioner/psids.cpp)
    target_include_directories(test_provisioner_psids PRIVATE ${PROJECT_SOURCE_DIR}/tools)
    target_link_libraries(test_provisioner_psids PRIVATE GTest::gtest_main)
    target_compile_features(test_provisioner_psids PRIVATE cxx_std_17)
    gtest_discover_tests(test_provisioner_psids TEST_PREFIX pki.)

    add_executable(test_cli_commands test_cli_commands.cpp)
    target_compile_definitions(test_cli_commands PRIVATE
        V2XPKI_CLI_BINARY="$<TARGET_FILE:v2x-pki-client>"
        FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
    target_link_libraries(test_cli_commands PRIVATE GTest::gtest_main)
    target_compile_features(test_cli_commands PRIVATE cxx_std_17)
    add_dependencies(test_cli_commands v2x-pki-client)
    gtest_discover_tests(test_cli_commands TEST_PREFIX pki.)
endif()

add_executable(test_result test_result.cpp)
target_link_libraries(test_result PRIVATE v2xpki-facade GTest::gtest_main)
gtest_discover_tests(test_result TEST_PREFIX pki.)

add_executable(test_request_hash test_request_hash.cpp)
target_include_directories(test_request_hash PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(test_request_hash PRIVATE v2xpki-crypto GTest::gtest_main)
gtest_discover_tests(test_request_hash TEST_PREFIX pki.)

add_executable(test_static_bytes test_static_bytes.cpp)
target_include_directories(test_static_bytes PRIVATE ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(test_static_bytes PRIVATE GTest::gtest_main)
target_compile_features(test_static_bytes PRIVATE cxx_std_17)
gtest_discover_tests(test_static_bytes TEST_PREFIX pki.)

add_executable(test_http_client test_http_client.cpp)
target_include_directories(test_http_client PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(test_http_client PRIVATE v2xpki-transport GTest::gtest_main)
gtest_discover_tests(test_http_client TEST_PREFIX pki.)

add_executable(test_trust_chain test_trust_chain.cpp)
target_include_directories(test_trust_chain PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(test_trust_chain PRIVATE v2xpki-transport GTest::gtest_main)
gtest_discover_tests(test_trust_chain TEST_PREFIX pki.)

add_executable(test_revocation test_revocation.cpp)
target_link_libraries(test_revocation PRIVATE v2xpki-transport GTest::gtest_main)
gtest_discover_tests(test_revocation TEST_PREFIX pki.)

add_executable(test_crl_decode test_crl_decode.cpp)
target_include_directories(test_crl_decode PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(test_crl_decode PRIVATE v2xpki-transport GTest::gtest_main)
gtest_discover_tests(test_crl_decode TEST_PREFIX pki.)

add_executable(test_response_auth test_response_auth.cpp)
target_include_directories(test_response_auth PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(test_response_auth PRIVATE v2xpki-transport GTest::gtest_main)
gtest_discover_tests(test_response_auth TEST_PREFIX pki.)

add_executable(test_curve_point test_curve_point.cpp)
target_include_directories(test_curve_point PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(test_curve_point PRIVATE v2xpki-transport GTest::gtest_main)
gtest_discover_tests(test_curve_point TEST_PREFIX pki.)

add_executable(test_whole_cert_hash test_whole_cert_hash.cpp)
target_include_directories(test_whole_cert_hash PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_compile_definitions(test_whole_cert_hash PRIVATE
    FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
target_link_libraries(test_whole_cert_hash PRIVATE v2xpki-transport GTest::gtest_main)
gtest_discover_tests(test_whole_cert_hash TEST_PREFIX pki.)

add_executable(test_permissions test_permissions.cpp)
target_include_directories(test_permissions PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_compile_definitions(test_permissions PRIVATE
    FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
target_link_libraries(test_permissions PRIVATE v2xpki-transport GTest::gtest_main)
gtest_discover_tests(test_permissions TEST_PREFIX pki.)

add_executable(test_authorization_response_code test_authorization_response_code.cpp)
target_link_libraries(test_authorization_response_code PRIVATE v2xpki-crypto GTest::gtest_main)
gtest_discover_tests(test_authorization_response_code TEST_PREFIX pki.)

add_executable(test_trust_list test_trust_list.cpp)
target_include_directories(test_trust_list PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(test_trust_list PRIVATE v2xpki-facade GTest::gtest_main)
gtest_discover_tests(test_trust_list TEST_PREFIX pki.)

add_executable(test_ec_request test_ec_request.cpp)
target_include_directories(test_ec_request PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(test_ec_request PRIVATE v2xpki-facade GTest::gtest_main)
gtest_discover_tests(test_ec_request TEST_PREFIX pki.)

add_executable(test_at_request test_at_request.cpp)
target_include_directories(test_at_request PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(test_at_request PRIVATE v2xpki-facade GTest::gtest_main)
gtest_discover_tests(test_at_request TEST_PREFIX pki.)

add_executable(test_discovery_pins test_discovery_pins.cpp)
target_compile_definitions(test_discovery_pins PRIVATE
    FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
target_link_libraries(test_discovery_pins PRIVATE v2xpki-facade GTest::gtest_main)
gtest_discover_tests(test_discovery_pins TEST_PREFIX pki.)

add_executable(test_signed_message test_signed_message.cpp)
target_compile_definitions(test_signed_message PRIVATE
    FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
target_include_directories(test_signed_message PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(test_signed_message PRIVATE v2xpki-facade GTest::gtest_main)
gtest_discover_tests(test_signed_message TEST_PREFIX pki.)

add_executable(test_cert_parse test_cert_parse.cpp)
target_compile_definitions(test_cert_parse PRIVATE
    FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
target_include_directories(test_cert_parse PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(test_cert_parse PRIVATE v2xpki-facade GTest::gtest_main)
gtest_discover_tests(test_cert_parse TEST_PREFIX pki.)

add_executable(test_facade test_facade.cpp)
target_link_libraries(test_facade PRIVATE v2xpki-facade GTest::gtest_main)
gtest_discover_tests(test_facade TEST_PREFIX pki.)

add_executable(test_dc_url test_dc_url.cpp)
target_link_libraries(test_dc_url PRIVATE v2xpki-facade GTest::gtest_main)
gtest_discover_tests(test_dc_url TEST_PREFIX pki.)

# Integration test — hits Castell LIVE; manual add_test (no gtest_discover_tests).
add_executable(test_integration_castell test_integration_castell.cpp)
target_link_libraries(test_integration_castell PRIVATE v2xpki-facade GTest::gtest_main)
target_include_directories(test_integration_castell PRIVATE ${PROJECT_SOURCE_DIR}/src)
add_test(NAME pki.integration_castell COMMAND test_integration_castell)
set_tests_properties(pki.integration_castell PROPERTIES LABELS live)

add_executable(test_canonical_id test_canonical_id.cpp)
target_link_libraries(test_canonical_id PRIVATE v2xpki-facade GTest::gtest_main)
target_include_directories(test_canonical_id PRIVATE ${PROJECT_SOURCE_DIR}/src)
gtest_discover_tests(test_canonical_id TEST_PREFIX pki.)

add_executable(test_golden_bytes test_golden_bytes.cpp)
target_link_libraries(test_golden_bytes PRIVATE v2xpki-transport GTest::gtest_main)
target_include_directories(test_golden_bytes PRIVATE ${PROJECT_SOURCE_DIR}/src)
gtest_discover_tests(test_golden_bytes TEST_PREFIX pki.)

add_executable(test_time64 test_time64.cpp ${PROJECT_SOURCE_DIR}/src/internal/coer.cpp)
target_link_libraries(test_time64 PRIVATE v2xpki-codecs GTest::gtest_main)
target_include_directories(test_time64 PRIVATE ${PROJECT_SOURCE_DIR}/src)
gtest_discover_tests(test_time64 TEST_PREFIX pki.)

add_executable(test_oer_extension_skip test_oer_extension_skip.cpp)
target_link_libraries(test_oer_extension_skip PRIVATE v2xpki-codecs GTest::gtest_main)
gtest_discover_tests(test_oer_extension_skip TEST_PREFIX pki.)
