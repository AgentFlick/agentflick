#!/bin/bash
# Generates Python stubs for Substrate's ateapi and credential provider APIs from a substrate checkout.
# Usage: deploy/substrate/hack/gen-ateapi.sh /path/to/substrate
set -euo pipefail
src="${1:?substrate checkout}"
out="$(cd "$(dirname "$0")/../../.." && pwd)/agentflick/substrate/gen"
rm -rf "$out" && mkdir -p "$out"
python -m grpc_tools.protoc -I "$src/api" --python_out="$out" --grpc_python_out="$out" \
  "$src/api/ateapi/v1/ateapi.proto" "$src/api/credprovider/v1/credprovider.proto"
git -C "$src" rev-parse HEAD > "$out/SUBSTRATE_COMMIT"
