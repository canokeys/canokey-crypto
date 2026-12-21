# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.20)
project(crypto-rust-interop C)

find_package(Python3 REQUIRED COMPONENTS Interpreter)
set(USE_OPENSSL_CURVE448 OFF)
set(USE_MBEDCRYPTO ON)
add_subdirectory(.. crypto)
add_library(host-provider OBJECT host.c)
target_link_libraries(host-provider PRIVATE canokey-crypto)
add_custom_target(interop
    # Cargo does not track changes to files passed as linker arguments.
    # Always relink the example in this fixture's private target directory.
    COMMAND cargo clean --offline --release -p canokey-crypto-native --target-dir "${CMAKE_BINARY_DIR}/cargo"
    COMMAND cargo rustc --release --offline --locked -p canokey-crypto-native
            --example interop --all-features --target-dir "${CMAKE_BINARY_DIR}/cargo" --
            -C link-arg=$<TARGET_OBJECTS:host-provider>
            -C link-arg=$<TARGET_FILE:canokey-crypto>
            -C link-arg=$<TARGET_FILE:tfpsacrypto>
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/interop.py"
            "${CMAKE_BINARY_DIR}/cargo/release/examples/interop"
    DEPENDS host-provider canokey-crypto tfpsacrypto
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    VERBATIM)
