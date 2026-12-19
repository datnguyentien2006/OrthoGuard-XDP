#!/usr/bin/env bash
# Build og-extract-v2 on Google Colab / Kaggle free tier (no apt installs).
# Usage: bash tools/og_extract_v2/build_colab.sh
set -eu
cd "$(dirname "$0")"
CC="${CC:-gcc}"
"$CC" -O3 -std=c11 -Wall -Wextra -Werror -I../../common og_extract_v2.c -o og-extract-v2
./og-extract-v2 --version-json
