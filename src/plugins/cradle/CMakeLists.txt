# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Kunihiro Ishiguro

# The plugin embeds a grpc++ server, so it is the one plugin with C++ in it.
# It is off when grpc++, protobuf or the generators of the stubs are missing.

find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
  pkg_check_modules(CRADLE_GRPC QUIET grpc++ protobuf)
endif()
if(NOT CRADLE_GRPC_FOUND)
  message(WARNING "-- grpc++ or protobuf not found - cradle plugin disabled")
  return()
endif()

find_program(CRADLE_GRPC_CPP_PLUGIN grpc_cpp_plugin)
if(NOT CRADLE_GRPC_CPP_PLUGIN)
  message(WARNING "-- grpc_cpp_plugin not found - cradle plugin disabled")
  return()
endif()

# The stubs must come from the protoc of the protobuf which is linked: the
# headers refuse code of another version. The first protoc in the PATH may
# be another one, so the one next to the library is tried first.
pkg_get_variable(CRADLE_PROTOBUF_PREFIX protobuf prefix)
string(REPLACE ":" ";" CRADLE_PROTOC_DIRS "$ENV{PATH}")
list(PREPEND CRADLE_PROTOC_DIRS ${CRADLE_PROTOBUF_PREFIX}/bin)
unset(CRADLE_PROTOC)
foreach(dir ${CRADLE_PROTOC_DIRS})
  if(EXISTS ${dir}/protoc)
    execute_process(
      COMMAND ${dir}/protoc --version
      OUTPUT_VARIABLE CRADLE_PROTOC_VERSION
      OUTPUT_STRIP_TRAILING_WHITESPACE
      ERROR_QUIET
    )
    string(REPLACE "libprotoc " "" CRADLE_PROTOC_VERSION "${CRADLE_PROTOC_VERSION}")
    if(CRADLE_PROTOC_VERSION AND
       CRADLE_PROTOC_VERSION VERSION_EQUAL CRADLE_GRPC_protobuf_VERSION)
      set(CRADLE_PROTOC ${dir}/protoc)
      break()
    endif()
  endif()
endforeach()
if(NOT CRADLE_PROTOC)
  message(WARNING "-- no protoc of protobuf ${CRADLE_GRPC_protobuf_VERSION} found - cradle plugin disabled")
  return()
endif()

enable_language(CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(CRADLE_PROTO_DIR ${CMAKE_CURRENT_SOURCE_DIR}/proto)
set(CRADLE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen)
set(CRADLE_GEN_SOURCES
  ${CRADLE_GEN_DIR}/cradle.pb.cc
  ${CRADLE_GEN_DIR}/cradle.grpc.pb.cc
)
set(CRADLE_GEN_HEADERS
  ${CRADLE_GEN_DIR}/cradle.pb.h
  ${CRADLE_GEN_DIR}/cradle.grpc.pb.h
)
file(MAKE_DIRECTORY ${CRADLE_GEN_DIR})

add_custom_command(
  OUTPUT ${CRADLE_GEN_SOURCES} ${CRADLE_GEN_HEADERS}
  COMMAND ${CRADLE_PROTOC}
    --proto_path=${CRADLE_PROTO_DIR}
    --cpp_out=${CRADLE_GEN_DIR}
    --grpc_out=${CRADLE_GEN_DIR}
    --plugin=protoc-gen-grpc=${CRADLE_GRPC_CPP_PLUGIN}
    ${CRADLE_PROTO_DIR}/cradle.proto
  DEPENDS ${CRADLE_PROTO_DIR}/cradle.proto
  COMMENT "Generating the C++ stubs of cradle.proto"
  VERBATIM
)

# the generated code is not held to the warnings of VPP
add_library(cradle_proto STATIC ${CRADLE_GEN_SOURCES})
set_target_properties(cradle_proto PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_options(cradle_proto PRIVATE -w PUBLIC ${CRADLE_GRPC_CFLAGS_OTHER})
target_include_directories(cradle_proto PUBLIC ${CRADLE_GEN_DIR} ${CRADLE_GRPC_INCLUDE_DIRS})

# pkg-config lists every library grpc++ is made of, only those which are
# used become dependencies
set(CRADLE_GRPC_LIBS -Wl,--as-needed ${CRADLE_GRPC_LDFLAGS})

add_vpp_plugin(cradle
  SOURCES
  bfd.c
  bfd_node.c
  bridge.c
  cli.c
  config.c
  cradle.c
  es.c
  etree.c
  gtp.c
  gtp_node.c
  irb.c
  l2.c
  xc.c
  l3.c
  mpls_dpo.c
  mpls_node.c
  relay.c
  relay_node.c
  server.cc
  srv6.c
  srv6_node.c

  MULTIARCH_SOURCES
  bfd_node.c
  gtp_node.c
  mpls_node.c
  relay_node.c
  srv6_node.c

  LINK_LIBRARIES
  cradle_proto
  ${CRADLE_GRPC_LIBS}
)

# a client of the server, for the tests
add_vpp_executable(cradle_test_client
  SOURCES test_client.cc
  LINK_LIBRARIES cradle_proto ${CRADLE_GRPC_LIBS}
  NO_INSTALL
)
