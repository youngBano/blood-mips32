#!/usr/bin/env bash
set -euo pipefail

if [[ -z "${PSPDEV:-}" ]]; then
    echo "ERROR: PSPDEV environment variable is not set." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CC="${PSPDEV}/bin/psp-gcc"
AR="${PSPDEV}/bin/psp-ar"
CFLAGS="-O2 -G0 -std=c99 -Wall -Wextra -I${PSPDEV}/psp/sdk/include"

OUT_DIR="${1:-${SCRIPT_DIR}/build}"
mkdir -p "${OUT_DIR}/headless"

echo "Building libblood_psp_rt_headless.a (minimal Layer 1 headless C fallback)..."
"${CC}" ${CFLAGS} -c "${SCRIPT_DIR}/psp_rt.c" -o "${OUT_DIR}/headless/psp_rt.o"
"${CC}" ${CFLAGS} -fno-builtin -c "${SCRIPT_DIR}/psp_atomics.c" -o "${OUT_DIR}/headless/psp_atomics.o"
"${CC}" ${CFLAGS} -c "${SCRIPT_DIR}/psp_fs.c" -o "${OUT_DIR}/headless/psp_fs.o"
"${AR}" rcs "${OUT_DIR}/libblood_psp_rt_headless.a" \
    "${OUT_DIR}/headless/psp_rt.o" \
    "${OUT_DIR}/headless/psp_atomics.o" \
    "${OUT_DIR}/headless/psp_fs.o"

echo "Built:"
echo "  ${OUT_DIR}/libblood_psp_rt_headless.a"
