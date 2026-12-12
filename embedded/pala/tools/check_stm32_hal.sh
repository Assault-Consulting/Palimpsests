#!/bin/sh
# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
#
# Compile the STM32 binding and example against ST's HAL, for one family.
# A check of names and types; nothing is run.
#
#   check_stm32_hal.sh DIR FAMILY DEVICE CPU
#   check_stm32_hal.sh ~/st f4 STM32F446xx cortex_m4
#
# DIR holds clones from github.com/STMicroelectronics:
#   hal_<family>   stm32<family>xx_hal_driver
#   dev_<family>   cmsis_device_<family>
#   cmsis          cmsis-core
# The compiler is clang as shipped with zig (pip install ziglang).
set -eu
dir=$1; f=$2; dev=$3; cpu=$4
here=$(cd "$(dirname "$0")/.." && pwd)
core=$(dirname "$(find "$dir/cmsis" -name core_cm4.h | grep -v Core_A | head -1)")
work=$(mktemp -d)
cp "$dir/hal_$f/Inc/stm32${f}xx_hal_conf_template.h" "$work/stm32${f}xx_hal_conf.h"
printf '#include "stm32%sxx_hal.h"\n' "$f" > "$work/main.h"
# the HAL asks for these two headers of a C library; nothing here calls into one
: > "$work/math.h"
cat > "$work/string.h" <<'H'
#include <stddef.h>
void *memcpy(void *, const void *, size_t);
void *memset(void *, int, size_t);
int memcmp(const void *, const void *, size_t);
size_t strlen(const char *);
H
flags="-target thumb-freestanding-eabi -mcpu=$cpu -Os -std=c99 -ffreestanding -Wall -Wextra -Werror -Wno-self-assign -D$dev -DUSE_HAL_DRIVER -I$work -I$dir/hal_$f/Inc -I$dir/hal_$f/Inc/Legacy -I$dir/dev_$f/Include -I$core -I$here/include -I$here/ports -I$here/log -I$here/ports/stm32 -I$here/examples/two_regions -I$here/examples/stm32_two_regions"
for src in ports/stm32/pala_stm32_flash.c examples/stm32_two_regions/pala_stm32_demo.c \
           examples/two_regions/pala_two_regions.c ports/pala_flash.c log/pala_log.c log/pala_link.c \
           src/pala_core.c; do
    # shellcheck disable=SC2086
    python3 -m ziglang cc $flags -c "$here/$src" -o "$work/$(basename "$src" .c).o"
done
# shellcheck disable=SC2086
unit=$(printf '#include "pala_stm32_flash.h"\nUNIT PALA_STM32_FLASH_UNIT\n' |
       python3 -m ziglang cc $flags -E -P -x c - | grep '^UNIT')
echo "$f $dev: compiled, $unit"
rm -rf "$work"
