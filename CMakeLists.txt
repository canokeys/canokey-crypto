cmake_minimum_required(VERSION 3.16)
project(canokey-crypto C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall")

option(USE_MBEDCRYPTO "Use mbed-crypto as the crypto implementation" ON)
option(USE_OPENSSL_CURVE448 "Use OpenSSL EVP for software Ed448 and X448" ${USE_MBEDCRYPTO})
option(TEST_WITH_MBEDCRYPTO "Enable cross-validation tests against mbedtls" ON)
option(USE_PLATFORM_KECCAK_P1600 "Use a platform-provided Keccak-p1600 implementation" OFF)

if(USE_MBEDCRYPTO OR (ENABLE_CRYPTO_TESTS AND TEST_WITH_MBEDCRYPTO))
    find_package(Git REQUIRED)
    set(USE_STATIC_TF_PSA_CRYPTO_LIBRARY ON CACHE BOOL "")
    set(USE_SHARED_TF_PSA_CRYPTO_LIBRARY OFF CACHE BOOL "")
    set(ENABLE_PROGRAMS OFF CACHE BOOL "")
    set(ENABLE_TESTING OFF CACHE BOOL "")
    # The Ed25519 extension belongs to this build, never to the pinned checkout.
    # All consumers, including callers of private ECP APIs, need the same headers.
    set(psa_source "${CMAKE_CURRENT_BINARY_DIR}/_deps/tf-psa-crypto-src")
    set(psa_patch "${CMAKE_CURRENT_SOURCE_DIR}/tf-psa-crypto-ed25519.patch")
    file(GLOB_RECURSE psa_inputs CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/tf-psa-crypto/*")
    list(FILTER psa_inputs EXCLUDE REGEX "/([.]git|__pycache__)(/|$)")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${psa_patch}" ${psa_inputs})
    file(REMOVE_RECURSE "${psa_source}")
    file(COPY "${CMAKE_CURRENT_SOURCE_DIR}/tf-psa-crypto/" DESTINATION "${psa_source}"
         PATTERN ".git" EXCLUDE PATTERN "__pycache__" EXCLUDE)
    # A build directory inside the parent Git tree must not resolve patch paths
    # against that repository. Accept checkouts patched by older builds too.
    set(apply "${CMAKE_COMMAND}" -E env "GIT_CEILING_DIRECTORIES=${CMAKE_CURRENT_BINARY_DIR}/_deps"
              "${GIT_EXECUTABLE}" apply)
    execute_process(COMMAND ${apply} --reverse --check "${psa_patch}"
        WORKING_DIRECTORY "${psa_source}" RESULT_VARIABLE patched ERROR_QUIET)
    if(NOT patched EQUAL 0)
        execute_process(COMMAND ${apply} "${psa_patch}"
            WORKING_DIRECTORY "${psa_source}" RESULT_VARIABLE patch_result)
        if(NOT patch_result EQUAL 0)
            message(FATAL_ERROR "Failed to apply the TF-PSA Ed25519 patch in ${psa_source}")
        endif()
    endif()
    add_definitions(-DMBEDTLS_ECP_DP_ED25519_ENABLED)
    add_subdirectory("${psa_source}" tf-psa-crypto)
endif()

file(GLOB SRC src/*.c)
if(USE_PLATFORM_KECCAK_P1600)
    list(FILTER SRC EXCLUDE REGEX "/keccak_p1600\\.c$")
endif()
add_library(canokey-crypto STATIC ${SRC})
if(USE_OPENSSL_CURVE448)
    find_package(OpenSSL 1.1.1 REQUIRED COMPONENTS Crypto)
    target_compile_definitions(canokey-crypto PRIVATE CANOKEY_OPENSSL_CURVE448)
    target_link_libraries(canokey-crypto OpenSSL::Crypto)
endif()
if(USE_MBEDCRYPTO)
    target_compile_definitions(canokey-crypto PUBLIC USE_MBEDCRYPTO)
    target_link_libraries(canokey-crypto tfpsacrypto)
    target_include_directories(
        canokey-crypto
        PUBLIC ${psa_source}/include
        PUBLIC ${psa_source}/drivers/builtin/include
        PRIVATE ${psa_source}/drivers/pqcp/mldsa-native/mldsa
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party/mlkem-native/mlkem
    )
endif()
target_include_directories(canokey-crypto PUBLIC include)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake/Modules")

option(ENABLE_CRYPTO_TESTS "Perform unit tests after build" OFF)
if(ENABLE_CRYPTO_TESTS)
    # for coverage
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=address")
    else()
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fstack-usage --coverage")
    endif()

    find_package(CMocka CONFIG REQUIRED)
    include(AddCMockaTest)
    include(AddMockedTest)
    add_subdirectory(test)
    enable_testing()
endif(ENABLE_CRYPTO_TESTS)
