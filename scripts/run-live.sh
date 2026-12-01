#!/usr/bin/env bash
set -euo pipefail

# Build as the developer. The transient service receives the packet-socket capability.
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
web="$root/src/TrafficAnalyzer.Web"
dotnet_bin=$(command -v dotnet)
"$dotnet_bin" build "$web/TrafficAnalyzer.Web.csproj" --configuration Debug

sudo systemd-run --unit=traffic-analyzer --collect --service-type=exec \
    --uid="$(id -un)" --gid="$(id -gn)" --working-directory="$web" \
    --property=AmbientCapabilities=CAP_NET_RAW \
    --property=CapabilityBoundingSet=CAP_NET_RAW \
    --property=NoNewPrivileges=yes \
    "$dotnet_bin" "$web/bin/Debug/net10.0/TrafficAnalyzer.Web.dll" \
    --urls http://127.0.0.1:5285
