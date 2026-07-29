cmake_minimum_required(VERSION 3.16)
project(FHEAssignment5 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(OpenFHE CONFIG REQUIRED)

set(CMAKE_CXX_FLAGS ${OpenFHE_CXX_FLAGS})
include_directories(${OPENMP_INCLUDES})
include_directories(${OpenFHE_INCLUDE})
include_directories(${OpenFHE_INCLUDE}/third-party/include)
include_directories(${OpenFHE_INCLUDE}/core)
include_directories(${OpenFHE_INCLUDE}/pke)
link_directories(${OpenFHE_LIBDIR})

add_executable(encrypted_conv src/encrypted_conv.cpp)
target_link_libraries(encrypted_conv ${OpenFHE_SHARED_LIBRARIES})
