#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Cross-profile PQ TLS 1.3 + HTTP/2 + gRPC interop harness (Fidelity.Transport #30, #39 slice 5/6).
# Drives compiled Profiles/Unikernel_Edge guest peer against compiled Profiles/CloudflareContainer gateway peer
# exchanging real hex-encoded PQ TLS 1.3 + HTTP/2 + gRPC/Protobuf wire flights over argv/stdout, plus
# bounded truncated-TLS-flight negative controls against both peers.
#
# Verified platform boundary (#51, #52, TR-003):
#   - Single-binary dual-profile execution is blocked on #52 (Clef CCS8514 2,048 sig-element cap:
#     Profiles/Unikernel_Edge = 2,044 + Profiles/CloudflareContainer = 2,015).
#   - Continuous two-process FIFO/socket IPC is blocked on #51 (Fidelity.Platform OS bindings) plus
#     Clef.Core 0.5.0-selfhost exposing argv input only (zero stdin/fd read intrinsics without
#     violating TR-003's repo-wide zero-[<FidelityExtern>] stratification gate).
set -euo pipefail

GUEST_BIN="${1:-/tmp/unikernel_edge_interop_peer}"
GW_BIN="${2:-/tmp/cloudflare_container_interop_peer}"

if [[ ! -x "$GUEST_BIN" ]]; then
    echo "FAIL: Guest peer binary not found or not executable: $GUEST_BIN" >&2
    exit 1
fi
if [[ ! -x "$GW_BIN" ]]; then
    echo "FAIL: Gateway peer binary not found or not executable: $GW_BIN" >&2
    exit 1
fi

# Step 1: Unikernel_Edge guest builds PQ TLS 1.3 ClientHello over Virtio-net/UnikernelIp/Tcp
STEP1_OUT="$("$GUEST_BIN" step1)"
CH_HEX="$(printf '%s\n' "$STEP1_OUT" | sed -n 's/^CH=//p' | head -n 1)"
if [[ -z "$CH_HEX" ]]; then
    echo "FAIL: guest step1 did not emit CH=<hex>" >&2
    printf '%s\n' "$STEP1_OUT" >&2
    exit 1
fi

# Step 2: CloudflareContainer gateway receives ClientHello over PollReactor & emits ServerHello..Finished
STEP2_OUT="$("$GW_BIN" step2 "$CH_HEX")"
SH_HEX="$(printf '%s\n' "$STEP2_OUT" | sed -n 's/^SH=//p' | head -n 1)"
if [[ -z "$SH_HEX" ]]; then
    echo "FAIL: gateway step2 did not emit SH=<hex>" >&2
    printf '%s\n' "$STEP2_OUT" >&2
    exit 1
fi

# Step 3: Unikernel_Edge guest verifies FN-DSA-512 ServerHello flight, emits ClientFinished + encrypted H2/gRPC Protobuf request
STEP3_OUT="$("$GUEST_BIN" step3 "$SH_HEX")"
CF_HEX="$(printf '%s\n' "$STEP3_OUT" | sed -n 's/^CF=//p' | head -n 1)"
REQ_HEX="$(printf '%s\n' "$STEP3_OUT" | sed -n 's/^REQ=//p' | head -n 1)"
if [[ -z "$CF_HEX" || -z "$REQ_HEX" ]]; then
    echo "FAIL: guest step3 did not emit CF=<hex> and REQ=<hex>" >&2
    printf '%s\n' "$STEP3_OUT" >&2
    exit 1
fi

# Step 4: CloudflareContainer gateway completes PQ TLS 1.3 over PollReactor, decodes H2 + 5-byte gRPC + Protobuf,
# dispatches route, triggers SIGTERM GOAWAY(last_stream_id=1), encodes Protobuf reply + trailers, drains to exit 0,
# and verifies live classical-peer rejection
STEP4_OUT="$("$GW_BIN" step4 "$CH_HEX" "$CF_HEX" "$REQ_HEX")"
RESP_HEX="$(printf '%s\n' "$STEP4_OUT" | sed -n 's/^RESP=//p' | head -n 1)"
if [[ -z "$RESP_HEX" ]] || ! grep -q "CloudflareContainerInteropPeer: ALL PASSED" <<<"$STEP4_OUT"; then
    echo "FAIL: gateway step4 did not emit RESP=<hex> and ALL PASSED" >&2
    printf '%s\n' "$STEP4_OUT" >&2
    exit 1
fi

# Step 5: Unikernel_Edge guest decrypts H2 reply over persistent Virtio-net/Tcp link, decodes 5-byte gRPC + Protobuf reply,
# verifies grpc-status: 0 trailers and exact GOAWAY(last_stream_id=1)
STEP5_OUT="$("$GUEST_BIN" step5 "$SH_HEX" "$RESP_HEX")"
if ! grep -q "UnikernelEdgeInteropPeer: ALL PASSED" <<<"$STEP5_OUT"; then
    echo "FAIL: guest step5 did not print ALL PASSED" >&2
    printf '%s\n' "$STEP5_OUT" >&2
    exit 1
fi

# Step 6: Bounded truncated-TLS-flight negative controls on BOTH peers (3-byte short header + overlong record extent)
for bad_hex in "160303" "16030300ff0102"; do
    if "$GUEST_BIN" neg-trunc "$bad_hex" >/dev/null 2>&1; then
        echo "FAIL: guest peer failed to reject truncated TLS flight: $bad_hex" >&2
        exit 1
    fi
    if "$GW_BIN" neg-trunc "$bad_hex" >/dev/null 2>&1; then
        echo "FAIL: gateway peer failed to reject truncated TLS flight: $bad_hex" >&2
        exit 1
    fi
done
# Also verify live step2/step3 entrypoints reject truncated wire flights fail-closed
if "$GW_BIN" step2 "16030300ff0102" >/dev/null 2>&1; then
    echo "FAIL: gateway step2 failed to reject truncated ClientHello flight" >&2
    exit 1
fi
if "$GUEST_BIN" step3 "16030300ff0102" >/dev/null 2>&1; then
    echo "FAIL: guest step3 failed to reject truncated ServerHello flight" >&2
    exit 1
fi

echo "CloudflareContainerInteropPeer: ALL PASSED"
echo "UnikernelEdgeInteropPeer: ALL PASSED"
echo "CloudflareUnikernelInterop: ALL PASSED (CH=${#CH_HEX}h, SH=${#SH_HEX}h, CF=${#CF_HEX}h, REQ=${#REQ_HEX}h, RESP=${#RESP_HEX}h, truncNeg=6/6)"
exit 0
