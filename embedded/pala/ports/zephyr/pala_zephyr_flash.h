/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * The raw flash port on a flash area of Zephyr's flash map.
 *
 * A region of the log is one flash area: a partition of the devicetree.
 * This file says how to read and program it; everything else is
 * pala_flash.h.
 */
#ifndef PALA_ZEPHYR_FLASH_H
#define PALA_ZEPHYR_FLASH_H

#include <zephyr/storage/flash_map.h>

#include "pala_flash.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Describe an open flash area to the flash port. The program unit is
 * the area's write alignment. 0, or -ENOTSUP when that alignment is not
 * one the port handles (a power of two up to 32) or the area's size is
 * not a multiple of it. The area must stay open while the log is. */
int pala_zephyr_flash_dev(pala_flash_dev *dev, const struct flash_area *area);

/* Erase the whole area: before its first use as a region, and again only
 * after what it held has left the device. The port never calls this. */
int pala_zephyr_flash_erase(const struct flash_area *area);

#ifdef __cplusplus
}
#endif

#endif
