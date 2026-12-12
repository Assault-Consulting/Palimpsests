# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
#
# The directory above as a Zephyr module.
if(CONFIG_PALA)
  zephyr_library()
  zephyr_include_directories(../include)
  zephyr_library_sources(../src/pala_core.c)
  zephyr_library_sources_ifdef(CONFIG_PALA_PROFILE ../src/pala_profile.c)
  if(CONFIG_PALA_FLASH)
    zephyr_include_directories(../ports ../ports/zephyr)
    zephyr_library_sources(../ports/pala_flash.c ../ports/zephyr/pala_zephyr_flash.c)
  endif()
  if(CONFIG_PALA_LOG)
    zephyr_include_directories(../log)
    zephyr_library_sources(../log/pala_log.c ../log/pala_link.c)
  endif()
endif()
