#!/usr/bin/env bash
# Mechanical stratification, ClefPak DAG, standalone SafeSSL, zero-Python, and TR-003 zero-Farscape guardrail
# for FidelityFramework/Fidelity.Transport (#1, TR-002, TR-003, TR-005, TR-013).
set -euo pipefail

REPO_ROOT="$(cd "${1:-$(dirname "$0")/..}" && pwd)"
SRC_ROOT="$REPO_ROOT/src"
VIOLATIONS=0

fail() {
    echo "FAIL [$1]: $2"
    VIOLATIONS=$((VIOLATIONS + 1))
}

if [[ ! -d "$SRC_ROOT" ]]; then
    fail "TR-002" "Missing src/ directory under $REPO_ROOT"
    exit 1
fi

# 0. Zero Python files anywhere in the repository (including build/ and .clef/)
while IFS= read -r -d '' pyf; do
    rel="${pyf#$REPO_ROOT/}"
    fail "POLICY-NO-PYTHON" "Forbidden Python script inside Fidelity.Transport: $rel"
done < <(find "$REPO_ROOT" -path "$REPO_ROOT/.git" -prune -o -type f -name '*.py' -print0)

# 1. TR-003: Zero *.farscape.toml and zero Generated/*.clef anywhere in repo
while IFS= read -r -d '' f; do
    rel="${f#$REPO_ROOT/}"
    fail "TR-003" "Forbidden Farscape manifest inside Fidelity.Transport: $rel"
done < <(find "$REPO_ROOT" -path "$REPO_ROOT/.git" -prune -o -type f -name '*.farscape.toml' -print0)

while IFS= read -r -d '' f; do
    rel="${f#$REPO_ROOT/}"
    fail "TR-003" "Forbidden Generated/*.clef binding inside Fidelity.Transport: $rel"
done < <(find "$REPO_ROOT" -path "$REPO_ROOT/.git" -prune -o -type f -path '*/Generated/*.clef' -print0)

# 2. Scan ALL .clef files across entire repo (src/, tests/, build/, .clef/) for TR-003, TR-005, and CLEF2009
CLEF_COUNT=0
while IFS= read -r -d '' cf; do
    CLEF_COUNT=$((CLEF_COUNT + 1))
    rel="${cf#$REPO_ROOT/}"
    if grep -q $'\t' "$cf"; then
        fail "CLEF2009" "Forbidden literal tab character in $rel"
    fi
    # String-aware comment stripping so "///{" inside a string literal never suppresses code
    cleaned="$(awk '
        BEGIN { in_blk = 0 }
        {
            line = $0
            n = length(line)
            out = ""
            in_str = 0
            esc = 0
            i = 1
            while (i <= n) {
                if (in_blk) {
                    if (substr(line, i, 4) == "}///") {
                        in_blk = 0
                        i += 4
                    } else {
                        i++
                    }
                    continue
                }
                ch = substr(line, i, 1)
                if (in_str) {
                    out = out ch
                    if (esc) {
                        esc = 0
                    } else if (ch == "\\") {
                        esc = 1
                    } else if (ch == "\"") {
                        in_str = 0
                    }
                    i++
                } else {
                    if (substr(line, i, 4) == "///{") {
                        in_blk = 1
                        i += 4
                    } else if (substr(line, i, 2) == "//") {
                        break
                    } else {
                        if (ch == "\"") in_str = 1
                        out = out ch
                        i++
                    }
                }
            }
            print out
        }
    ' "$cf")"

    if grep -Eq '\[\s*<\s*FidelityExtern\b' <<<"$cleaned"; then
        ln="$(grep -En '\[\s*<\s*FidelityExtern\b' <<<"$cleaned" | head -n 1 | cut -d: -f1)"
        fail "TR-003" "Forbidden [<FidelityExtern>] in $rel:$ln"
    fi

    if grep -Eq '\b(type|interface)\s+ITransport\b' <<<"$cleaned"; then
        ln="$(grep -En '\b(type|interface)\s+ITransport\b' <<<"$cleaned" | head -n 1 | cut -d: -f1)"
        fail "TR-005" "Forbidden runtime polymorphic ITransport interface in $rel:$ln"
    fi
done < <(find "$REPO_ROOT" -path "$REPO_ROOT/.git" -prune -o -type f -name '*.clef' -print0)

# Helper: classify stratum of a src/ .fidproj path
classify_stratum() {
    local rel="$1" # relative to SRC_ROOT
    local top="${rel%%/*}"
    if [[ "$top" == "Http" ]]; then
        local rest="${rel#Http/}"
        local sub="${rest%%/*}"
        echo "Http/$sub"
    else
        echo "$top"
    fi
}

# Helper: check if target_stratum is allowed directly from src_stratum
is_edge_allowed() {
    local src="$1"
    local dst="$2"
    [[ "$src" == "$dst" ]] && return 0
    case "$src" in
        Contracts) return 1 ;;
        Framing) [[ "$dst" == "Contracts" ]] && return 0 ;;
        Local|Link|Net) [[ "$dst" == "Contracts" || "$dst" == "Framing" ]] && return 0 ;;
        Quic) [[ "$dst" == "Contracts" || "$dst" == "Framing" || "$dst" == "Net" ]] && return 0 ;;
        Protocols) [[ "$dst" == "Contracts" || "$dst" == "Framing" || "$dst" == "Net" || "$dst" == "Quic" ]] && return 0 ;;
        Http/Core) [[ "$dst" == "Contracts" ]] && return 0 ;;
        Http/Http1|Http/Http2) [[ "$dst" == "Contracts" || "$dst" == "Framing" || "$dst" == "Http/Core" ]] && return 0 ;;
        Http/Http3) [[ "$dst" == "Contracts" || "$dst" == "Framing" || "$dst" == "Quic" || "$dst" == "Http/Core" ]] && return 0 ;;
        Http/WebSocket) [[ "$dst" == "Contracts" || "$dst" == "Framing" || "$dst" == "Http/Core" || "$dst" == "Http/Http1" || "$dst" == "Http/Http2" || "$dst" == "Http/Http3" ]] && return 0 ;;
        Http/WebTransport) [[ "$dst" == "Contracts" || "$dst" == "Framing" || "$dst" == "Quic" || "$dst" == "Protocols" || "$dst" == "Http/Core" || "$dst" == "Http/Http3" ]] && return 0 ;;
        Http/Grpc) [[ "$dst" == "Contracts" || "$dst" == "Framing" || "$dst" == "Protocols" || "$dst" == "Http/Core" || "$dst" == "Http/Http1" || "$dst" == "Http/Http2" ]] && return 0 ;;
        Http/Server|Http/Client) [[ "$dst" != "Link" && "$dst" != "Profiles" ]] && return 0 ;;
        Profiles) return 0 ;;
        *) return 1 ;;
    esac
    return 1
}

# 3. Inspect ALL .fidproj manifests across entire repo (src/ AND tests/)
FIDPROJ_COUNT=0
declare -A PKG_STRATUM
declare -A PKG_DEPS

while IFS= read -r -d '' fp; do
    rel="${fp#$REPO_ROOT/}"
    fp_real="$(realpath -m "$fp")"
    fp_dir="$(dirname "$fp_real")"
    is_src=0
    stratum=""
    if [[ "$rel" == src/* ]]; then
        is_src=1
        FIDPROJ_COUNT=$((FIDPROJ_COUNT + 1))
        stratum="$(classify_stratum "${rel#src/}")"
        PKG_STRATUM["$fp_real"]="$stratum"
        PKG_DEPS["$fp_real"]=""
    fi

    # Strip comments before inspecting TOML sections
    stripped="$(sed 's/#.*$//' "$fp")"

    # TR-003: Zero [link] stanza anywhere in repo (handles spaced [ link ] / [ link.foo ])
    if grep -Eq '^\s*\[\s*link(\s*\.|\s*\])' <<<"$stripped"; then
        fail "TR-003" "Forbidden C [link] stanza in $rel"
    fi

    # TR-013: Zero SafeSSL/SafrSSL dependency or source reference anywhere in repo (handles spaced headers & single/double quotes)
    if awk '
        /^[[:space:]]*\[/ {
            hdr = tolower($0)
            gsub(/[[:space:]]/, "", hdr)
            in_dep_or_build = (hdr ~ /^\[dependencies/ || hdr ~ /^\[build\]/)
        }
        in_dep_or_build && tolower($0) ~ /(safessl|safrssl)/ { found = 1 }
        END { exit !found }
    ' <<<"$stripped"; then
        fail "TR-013" "Forbidden SafeSSL package or source reference in $rel"
    fi

    # TR-002: Enforce [build].sources stay strictly inside manifest directory across BOTH src/ and tests/
    while IFS= read -r src_item; do
        [[ -z "$src_item" ]] && continue
        src_real="$(realpath -m "$fp_dir/$src_item")"
        if [[ "$src_real" != "$fp_dir/"* ]]; then
            fail "TR-002" "Forbidden cross-directory [build].sources entry '$src_item' in $rel"
        fi
    done < <(awk '
        /^[[:space:]]*\[/ {
            hdr = tolower($0)
            gsub(/[[:space:]]/, "", hdr)
            in_b = (hdr ~ /^\[build\]/)
            in_s = 0
        }
        in_b && /sources[[:space:]]*=/ { in_s = 1 }
        in_s {
            line = $0
            while (match(line, /"[^"]+"|\x27[^\x27]+\x27/)) {
                s = substr(line, RSTART + 1, RLENGTH - 2)
                if (s ~ /\.clef$/) print s
                line = substr(line, RSTART + RLENGTH)
            }
            if ($0 ~ /\]/) in_s = 0
        }
    ' <<<"$stripped")

    if [[ $is_src -eq 1 ]]; then
        # Extract all dependency paths from [dependencies] (handles spaced headers and single/double quotes)
        while IFS= read -r dep_path; do
            [[ -z "$dep_path" ]] && continue
            dep_real="$(realpath -m "$fp_dir/$dep_path")"
            if [[ "$dep_real" == "$SRC_ROOT/"* ]]; then
                PKG_DEPS["$fp_real"]+="$dep_real"$'\n'
                dst_rel="${dep_real#$SRC_ROOT/}"
                dst_stratum="$(classify_stratum "$dst_rel")"
                if ! is_edge_allowed "$stratum" "$dst_stratum"; then
                    fail "TR-002" "Forbidden DAG edge $rel ($stratum) -> src/$dst_rel ($dst_stratum)"
                fi
                # Intra-Net/Tls checks
                if [[ "$stratum" == "Net" && "$dst_stratum" == "Net" ]]; then
                    if [[ "$rel" == src/Net/Tls/Contracts/* && "$dst_rel" != Net/Tls/Contracts/* ]]; then
                        fail "TR-002" "Net/Tls/Contracts cannot depend on src/$dst_rel"
                    fi
                    if [[ "$rel" == src/Net/Tls/Native/* && "$dst_rel" == Net/Tls/HostTls/* ]]; then
                        fail "TR-002" "Forbidden peer TLS dependency $rel -> src/$dst_rel"
                    fi
                    if [[ "$rel" == src/Net/Tls/HostTls/* && "$dst_rel" == Net/Tls/Native/* ]]; then
                        fail "TR-002" "Forbidden peer TLS dependency $rel -> src/$dst_rel"
                    fi
                fi
            else
                # External dependency check for Local/ and Link/
                if [[ "$stratum" == "Local" || "$stratum" == "Link" ]]; then
                    if grep -Eiq 'Fidelity\.(Http|IO)|Libssl|IoUring|PosixNet' <<<"$dep_path"; then
                        fail "TR-002" "Stratum $stratum ($rel) cannot depend on network/TLS external '$dep_path'"
                    fi
                fi
            fi
        done < <(awk '
            /^[[:space:]]*\[/ {
                hdr = tolower($0)
                gsub(/[[:space:]]/, "", hdr)
                in_dep = (hdr ~ /^\[dependencies/)
            }
            in_dep && /path[[:space:]]*=/ {
                if (match($0, /path[[:space:]]*=[[:space:]]*("[^"]+"|\x27[^\x27]+\x27)/)) {
                    s = substr($0, RSTART, RLENGTH)
                    sub(/^path[[:space:]]*=[[:space:]]*["\x27]/, "", s)
                    sub(/["\x27]$/, "", s)
                    print s
                }
            }
        ' <<<"$stripped")
    fi
done < <(find "$REPO_ROOT" -path "$REPO_ROOT/.git" -prune -o -type f -name '*.fidproj' -print0)

if [[ $FIDPROJ_COUNT -eq 0 ]]; then
    fail "TR-002" "No .fidproj manifests found under src/"
fi

# 4. Transitive closure check for Local/ and Link/ (zero Net/Quic/Protocols/Http) and cycle detection
for root_pkg in "${!PKG_STRATUM[@]}"; do
    root_st="${PKG_STRATUM[$root_pkg]}"
    declare -A SEEN=()
    queue=("$root_pkg")
    while [[ ${#queue[@]} -gt 0 ]]; do
        cur="${queue[0]}"
        queue=("${queue[@]:1}")
        while IFS= read -r nxt; do
            [[ -z "$nxt" ]] && continue
            if [[ "$nxt" == "$root_pkg" ]]; then
                fail "TR-002" "Dependency cycle detected involving ${root_pkg#$REPO_ROOT/}"
                continue
            fi
            if [[ -z "${SEEN[$nxt]+x}" ]]; then
                SEEN["$nxt"]=1
                nxt_st="${PKG_STRATUM[$nxt]:-}"
                if [[ "$root_st" == "Local" || "$root_st" == "Link" ]]; then
                    top_nxt="${nxt_st%%/*}"
                    if [[ "$top_nxt" == "Net" || "$top_nxt" == "Quic" || "$top_nxt" == "Protocols" || "$top_nxt" == "Http" ]]; then
                        fail "TR-002" "Transitive network/HTTP leak from ${root_pkg#$REPO_ROOT/} ($root_st) to ${nxt#$REPO_ROOT/} ($nxt_st)"
                    fi
                fi
                queue+=("$nxt")
            fi
        done <<<"${PKG_DEPS[$cur]:-}"
    done
    unset SEEN
done

if [[ $VIOLATIONS -gt 0 ]]; then
    echo "Stratification check FAILED with $VIOLATIONS violation(s)."
    exit 1
fi

echo "PASS: Fidelity.Transport stratification check clean ($FIDPROJ_COUNT .fidproj manifests, $CLEF_COUNT .clef files, 0 violations)."
exit 0
