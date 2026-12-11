# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.20.0)

# The module is two directories up. In a workspace that lists it in a
# west manifest this line is not needed.
list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../..)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(pala_two_regions)

target_sources(app PRIVATE src/main.c ../two_regions/pala_two_regions.c)
target_include_directories(app PRIVATE ../two_regions)
