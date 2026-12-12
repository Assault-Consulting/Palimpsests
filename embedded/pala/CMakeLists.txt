# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
#
# One list of sources, two ways to build them.
#
# Inside ESP-IDF this directory is a component: the core, the profile
# layer, the raw flash port, the machine's log on top of it, and the
# port's binding to an ESP-IDF partition.
# Anywhere else it is a plain CMake library of the portable parts; the
# file port is added where there is a C library with files.
#
# ports/stm32/pala_stm32_flash.c is not built here: it needs ST's HAL,
# and is added to the project that has it. Zephyr builds from
# zephyr/CMakeLists.txt, which adds ports/zephyr/pala_zephyr_flash.c.

set(PALA_SOURCES
    src/pala_core.c
    src/pala_profile.c
    ports/pala_flash.c
    log/pala_log.c
    log/pala_link.c)

if(ESP_PLATFORM)
    idf_component_register(
        SRCS ${PALA_SOURCES} ports/esp_idf/pala_esp_partition.c
        INCLUDE_DIRS include ports ports/esp_idf log
        REQUIRES esp_partition)
else()
    cmake_minimum_required(VERSION 3.13)
    project(pala C)
    add_library(pala STATIC ${PALA_SOURCES})
    target_include_directories(pala PUBLIC include ports log)
    set_property(TARGET pala PROPERTY C_STANDARD 99)
    option(PALA_STDIO_PORT "Build the file port (needs fsync and ftruncate)" OFF)
    if(PALA_STDIO_PORT)
        target_sources(pala PRIVATE ports/pala_stdio.c)
    endif()
endif()
