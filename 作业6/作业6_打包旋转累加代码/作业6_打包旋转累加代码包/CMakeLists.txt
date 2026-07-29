cmake_minimum_required(VERSION 3.16)

project(fhe_assignment6 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenFHE CONFIG REQUIRED)

set(CMAKE_CXX_FLAGS "${OpenFHE_CXX_FLAGS} ${CMAKE_CXX_FLAGS}")

include_directories(
    ${OPENMP_INCLUDES}
    ${OpenFHE_INCLUDE}
    ${OpenFHE_INCLUDE}/third-party/include
    ${OpenFHE_INCLUDE}/core
    ${OpenFHE_INCLUDE}/pke
)

link_directories(
    ${OpenFHE_LIBDIR}
    ${OPENMP_LIBRARIES}
)

add_executable(
    encrypted_conv_assignment5
    src/encrypted_conv_assignment5.cpp
)

target_link_libraries(
    encrypted_conv_assignment5
    PRIVATE
    OPENFHEpke
    OPENFHEcore
)

add_executable(
    encrypted_conv_assignment6
    src/encrypted_conv_assignment6.cpp
)

target_link_libraries(
    encrypted_conv_assignment6
    PRIVATE
    OPENFHEpke
    OPENFHEcore
)
