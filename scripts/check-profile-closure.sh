#!/usr/bin/env bash
# Reusable ClefPak transitive-closure and native ELF symbol-table auditor
# for FidelityFramework/Fidelity.Transport profiles (#10, TR-002, TR-008, TR-025, TR-026).
set -euo pipefail

usage() {
    cat <<'EOF'
Usage:
  scripts/check-profile-closure.sh <profile.fidproj> [--binary <elf_path>] --forbid <stratum1,stratum2,...>

Options:
  <profile.fidproj>          Root ClefPak profile or executable .fidproj manifest to audit.
  --binary <elf_path>        Optional compiled native ELF binary to inspect via nm -C.
  --forbid <csv>             Comma-separated forbidden strata/namespaces/libraries
                             (e.g. Net/,Quic/,Protocols/,Http/,Libssl,SafeSSL).
  -h, --help                 Show this help message.
EOF
}

PROFILE_ARG=""
BINARY_ARG=""
FORBID_CSV=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary)
            if [[ $# -lt 2 ]]; then
                echo "FAIL [ARGS]: --binary requires a path argument" >&2
                usage >&2
                exit 2
            fi
            BINARY_ARG="$2"
            shift 2
            ;;
        --forbid)
            if [[ $# -lt 2 ]]; then
                echo "FAIL [ARGS]: --forbid requires a comma-separated list" >&2
                usage >&2
                exit 2
            fi
            FORBID_CSV="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo "FAIL [ARGS]: Unknown option '$1'" >&2
            usage >&2
            exit 2
            ;;
        *)
            if [[ -z "$PROFILE_ARG" ]]; then
                PROFILE_ARG="$1"
            else
                echo "FAIL [ARGS]: Unexpected positional argument '$1'" >&2
                usage >&2
                exit 2
            fi
            shift
            ;;
    esac
done

if [[ -z "$PROFILE_ARG" || -z "$FORBID_CSV" ]]; then
    echo "FAIL [ARGS]: Both <profile.fidproj> and --forbid <csv> are required." >&2
    usage >&2
    exit 2
fi

if [[ ! -f "$PROFILE_ARG" ]]; then
    echo "FAIL [CLOSURE]: Manifest not found: $PROFILE_ARG" >&2
    exit 1
fi

if [[ -n "$BINARY_ARG" && ! -f "$BINARY_ARG" ]]; then
    echo "FAIL [ELF-SYM]: Binary not found: $BINARY_ARG" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ROOT_REAL="$(realpath -m "$PROFILE_ARG")"

# Parse comma-separated --forbid list into FORBID_TOKENS array
IFS=',' read -r -a RAW_TOKENS <<<"$FORBID_CSV"
declare -a FORBID_TOKENS=()
for tok in "${RAW_TOKENS[@]}"; do
    # Trim leading/trailing whitespace
    tok="${tok#"${tok%%[![:space:]]*}"}"
    tok="${tok%"${tok##*[![:space:]]}"}"
    [[ -n "$tok" ]] && FORBID_TOKENS+=("$tok")
done

if [[ ${#FORBID_TOKENS[@]} -eq 0 ]]; then
    echo "FAIL [ARGS]: --forbid list is empty." >&2
    exit 2
fi

# Format a manifest path concisely (relative to REPO_ROOT when inside repo)
fmt_path() {
    local p="$1"
    if [[ "$p" == "$REPO_ROOT/"* ]]; then
        echo "${p#$REPO_ROOT/}"
    else
        echo "$p"
    fi
}

# Extract [package].name from a .fidproj file (string-aware comment stripping)
extract_pkg_name() {
    local fp="$1"
    awk '
        function strip_comment(line,    i, n, ch, in_dq, in_sq, esc, out) {
            n = length(line)
            in_dq = 0; in_sq = 0; esc = 0; out = ""
            for (i = 1; i <= n; i++) {
                ch = substr(line, i, 1)
                if (in_dq) {
                    out = out ch
                    if (esc) esc = 0
                    else if (ch == "\\") esc = 1
                    else if (ch == "\"") in_dq = 0
                } else if (in_sq) {
                    out = out ch
                    if (ch == "\x27") in_sq = 0
                } else {
                    if (ch == "#") break
                    if (ch == "\"") in_dq = 1
                    else if (ch == "\x27") in_sq = 1
                    out = out ch
                }
            }
            return out
        }
        function trim(s) {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", s)
            return s
        }
        function unquote_str(s,    n, inner, i, ch, esc, out) {
            s = trim(s)
            n = length(s)
            if (n >= 2 && substr(s, 1, 1) == "\"" && substr(s, n, 1) == "\"") {
                inner = substr(s, 2, n - 2)
                out = ""; esc = 0
                for (i = 1; i <= length(inner); i++) {
                    ch = substr(inner, i, 1)
                    if (esc) { out = out ch; esc = 0 }
                    else if (ch == "\\") esc = 1
                    else out = out ch
                }
                return out
            }
            if (n >= 2 && substr(s, 1, 1) == "\x27" && substr(s, n, 1) == "\x27") {
                return substr(s, 2, n - 2)
            }
            return ""
        }
        {
            line = trim(strip_comment($0))
            sub(/\r$/, "", line)
            if (line == "") next
            if (substr(line, 1, 1) == "[" && substr(line, length(line), 1) == "]") {
                hdr = trim(substr(line, 2, length(line) - 2))
                if (hdr == "package" || hdr == "\"package\"" || hdr == "\x27package\x27") {
                    in_pkg = 1
                } else {
                    in_pkg = 0
                }
                next
            }
            if (in_pkg) {
                eq = index(line, "=")
                if (eq > 1) {
                    k = trim(substr(line, 1, eq - 1))
                    if (k == "name" || k == "\"name\"" || k == "\x27name\x27") {
                        v = unquote_str(substr(line, eq + 1))
                        if (v != "") {
                            print v
                            exit
                        }
                    }
                }
            }
        }
    ' "$fp"
}

# Strict TOML dependency extractor for all [dependencies*] forms (B2):
# Supports:
#   - [dependencies], ["dependencies"], ['dependencies']
#   - [dependencies.foo], [dependencies."foo"], ["dependencies"."foo"], [dependencies.'foo']
#   - Inline tables with bare OR quoted keys: foo = { path = "..." }, "foo" = { "path" = "..." }, "foo" = { 'path' = '...' }
#   - Dotted keys: foo.path = "...", "foo".path = "...", "foo"."path" = "..."
#   - Version-only shorthands (foo = "0.1.0") and recognized non-path dependency sub-keys
#   - Multi-line feature arrays inside dependency sub-tables
# Fail-closed: ANY unrecognized or malformed non-blank, non-comment line inside any [dependencies*]
# section emits "ERR:<lineno>:<line>" so no dependency declaration can silently bypass the walker.
extract_dep_paths() {
    local fp="$1"
    awk '
        function trim(s) {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", s)
            return s
        }
        function strip_comment(line,    i, n, ch, in_dq, in_sq, esc, out) {
            n = length(line)
            in_dq = 0; in_sq = 0; esc = 0; out = ""
            for (i = 1; i <= n; i++) {
                ch = substr(line, i, 1)
                if (in_dq) {
                    out = out ch
                    if (esc) esc = 0
                    else if (ch == "\\") esc = 1
                    else if (ch == "\"") in_dq = 0
                } else if (in_sq) {
                    out = out ch
                    if (ch == "\x27") in_sq = 0
                } else {
                    if (ch == "#") break
                    if (ch == "\"") in_dq = 1
                    else if (ch == "\x27") in_sq = 1
                    out = out ch
                }
            }
            return out
        }
        # Parse a TOML basic ("...") or literal (\x27...\x27) string.
        # Sets out_val[1] and returns 1 on success, 0 on syntax error.
        function parse_toml_string(s, out_val,    n, i, ch, esc, res) {
            s = trim(s)
            n = length(s)
            if (n < 2) return 0
            if (substr(s, 1, 1) == "\"" && substr(s, n, 1) == "\"") {
                res = ""; esc = 0
                for (i = 2; i < n; i++) {
                    ch = substr(s, i, 1)
                    if (esc) {
                        if (ch == "n") res = res "\n"
                        else if (ch == "t") res = res "\t"
                        else if (ch == "r") res = res "\r"
                        else if (ch == "b") res = res "\b"
                        else if (ch == "f") res = res "\f"
                        else if (ch == "\"" || ch == "\\") res = res ch
                        else return 0
                        esc = 0
                    } else if (ch == "\\") {
                        esc = 1
                    } else if (ch == "\"") {
                        return 0
                    } else {
                        res = res ch
                    }
                }
                if (esc) return 0
                out_val[1] = res
                return 1
            }
            if (substr(s, 1, 1) == "\x27" && substr(s, n, 1) == "\x27") {
                res = substr(s, 2, n - 2)
                if (index(res, "\x27") > 0) return 0
                out_val[1] = res
                return 1
            }
            return 0
        }
        # Parse a single TOML key segment (bare, basic string, or literal string).
        function parse_key_segment(seg, out_key,    tmp) {
            seg = trim(seg)
            if (seg == "") return 0
            if (substr(seg, 1, 1) == "\"" || substr(seg, 1, 1) == "\x27") {
                if (!parse_toml_string(seg, tmp)) return 0
                out_key[1] = tmp[1]
                return 1
            }
            if (seg ~ /^[A-Za-z0-9_-]+$/) {
                out_key[1] = seg
                return 1
            }
            return 0
        }
        # Split a TOML dotted key into segments[] outside quotes.
        # Returns segment count (> 0) on success, or 0 on syntax error.
        function parse_dotted_key(s, segs,    i, n, ch, in_dq, in_sq, esc, cur, cnt, tmp) {
            s = trim(s)
            n = length(s)
            if (n == 0) return 0
            in_dq = 0; in_sq = 0; esc = 0; cur = ""; cnt = 0
            for (i = 1; i <= n; i++) {
                ch = substr(s, i, 1)
                if (in_dq) {
                    cur = cur ch
                    if (esc) esc = 0
                    else if (ch == "\\") esc = 1
                    else if (ch == "\"") in_dq = 0
                } else if (in_sq) {
                    cur = cur ch
                    if (ch == "\x27") in_sq = 0
                } else {
                    if (ch == "\"") { in_dq = 1; cur = cur ch }
                    else if (ch == "\x27") { in_sq = 1; cur = cur ch }
                    else if (ch == ".") {
                        if (!parse_key_segment(cur, tmp)) return 0
                        cnt++; segs[cnt] = tmp[1]
                        cur = ""
                    } else {
                        cur = cur ch
                    }
                }
            }
            if (in_dq || in_sq) return 0
            if (!parse_key_segment(cur, tmp)) return 0
            cnt++; segs[cnt] = tmp[1]
            return cnt
        }
        # Find first top-level "=" outside quotes. Returns position or 0.
        function find_top_eq(s,    i, n, ch, in_dq, in_sq, esc) {
            n = length(s)
            in_dq = 0; in_sq = 0; esc = 0
            for (i = 1; i <= n; i++) {
                ch = substr(s, i, 1)
                if (in_dq) {
                    if (esc) esc = 0
                    else if (ch == "\\") esc = 1
                    else if (ch == "\"") in_dq = 0
                } else if (in_sq) {
                    if (ch == "\x27") in_sq = 0
                } else {
                    if (ch == "\"") in_dq = 1
                    else if (ch == "\x27") in_sq = 1
                    else if (ch == "=") return i
                }
            }
            return 0
        }
        function is_known_dep_prop(k) {
            return (k == "path" || k == "version" || k == "git" || k == "branch" || k == "tag" || k == "rev" || k == "registry" || k == "features" || k == "optional" || k == "default-features" || k == "default_features" || k == "package" || k == "checksum" || k == "sha256" || k == "verdict")
        }
        # Count net bracket delta ([ minus ]) outside quotes for multi-line arrays.
        function bracket_delta(s,    i, n, ch, in_dq, in_sq, esc, d) {
            n = length(s)
            in_dq = 0; in_sq = 0; esc = 0; d = 0
            for (i = 1; i <= n; i++) {
                ch = substr(s, i, 1)
                if (in_dq) {
                    if (esc) esc = 0
                    else if (ch == "\\") esc = 1
                    else if (ch == "\"") in_dq = 0
                } else if (in_sq) {
                    if (ch == "\x27") in_sq = 0
                } else {
                    if (ch == "\"") in_dq = 1
                    else if (ch == "\x27") in_sq = 1
                    else if (ch == "[") d++
                    else if (ch == "]") d--
                }
            }
            return d
        }
        # Parse a TOML inline table "{ k1 = v1, k2 = v2 }" and emit PATH:<val> if path is present.
        # Returns 1 if valid inline table of recognized dep keys, 0 otherwise.
        function parse_inline_dep_table(rhs,    n, inner, i, ch, in_dq, in_sq, esc, depth_b, depth_c, cur, cnt, items, eq, kpart, vpart, ksegs, kcnt, kname, sval) {
            rhs = trim(rhs)
            n = length(rhs)
            if (n < 2 || substr(rhs, 1, 1) != "{" || substr(rhs, n, 1) != "}") return 0
            inner = trim(substr(rhs, 2, n - 2))
            if (inner == "") return 0
            in_dq = 0; in_sq = 0; esc = 0; depth_b = 0; depth_c = 0
            cur = ""; cnt = 0
            for (i = 1; i <= length(inner); i++) {
                ch = substr(inner, i, 1)
                if (in_dq) {
                    cur = cur ch
                    if (esc) esc = 0
                    else if (ch == "\\") esc = 1
                    else if (ch == "\"") in_dq = 0
                } else if (in_sq) {
                    cur = cur ch
                    if (ch == "\x27") in_sq = 0
                } else {
                    if (ch == "\"") { in_dq = 1; cur = cur ch }
                    else if (ch == "\x27") { in_sq = 1; cur = cur ch }
                    else if (ch == "[") { depth_b++; cur = cur ch }
                    else if (ch == "]") { depth_b--; if (depth_b < 0) return 0; cur = cur ch }
                    else if (ch == "{") { depth_c++; cur = cur ch }
                    else if (ch == "}") { depth_c--; if (depth_c < 0) return 0; cur = cur ch }
                    else if (ch == "," && depth_b == 0 && depth_c == 0) {
                        cnt++; items[cnt] = trim(cur)
                        cur = ""
                    } else {
                        cur = cur ch
                    }
                }
            }
            if (in_dq || in_sq || depth_b != 0 || depth_c != 0) return 0
            if (trim(cur) != "") {
                cnt++; items[cnt] = trim(cur)
            }
            if (cnt == 0) return 0
            for (i = 1; i <= cnt; i++) {
                if (items[i] == "") return 0
                eq = find_top_eq(items[i])
                if (eq <= 1) return 0
                kpart = trim(substr(items[i], 1, eq - 1))
                vpart = trim(substr(items[i], eq + 1))
                kcnt = parse_dotted_key(kpart, ksegs)
                if (kcnt != 1) return 0
                kname = tolower(ksegs[1])
                if (!is_known_dep_prop(kname)) return 0
                if (kname == "path") {
                    if (!parse_toml_string(vpart, sval) || sval[1] == "") return 0
                    print "PATH:" sval[1]
                }
            }
            return 1
        }
        BEGIN {
            dep_mode = 0
            arr_depth = 0
        }
        {
            raw = $0
            sub(/\r$/, "", raw)
            line = trim(strip_comment(raw))
            if (line == "") next

            # Handle continuation of a multi-line features array inside a recognized dep sub-table
            if (arr_depth > 0) {
                arr_depth += bracket_delta(line)
                if (arr_depth < 0) {
                    print "ERR:" NR ":" line
                    arr_depth = 0
                }
                next
            }

            # TOML table header: [section] or [[array_of_tables]]
            if (substr(line, 1, 1) == "[" && substr(line, length(line), 1) == "]") {
                hdr_inner = line
                if (substr(hdr_inner, 1, 2) == "[[" && substr(hdr_inner, length(hdr_inner) - 1, 2) == "]]") {
                    hdr_inner = substr(hdr_inner, 3, length(hdr_inner) - 4)
                } else {
                    hdr_inner = substr(hdr_inner, 2, length(hdr_inner) - 2)
                }
                hcnt = parse_dotted_key(hdr_inner, hsegs)
                if (hcnt <= 0) {
                    print "ERR:" NR ":" line
                    dep_mode = 0
                } else if (tolower(hsegs[1]) == "dependencies") {
                    dep_mode = (hcnt == 1) ? 1 : 2
                } else {
                    dep_mode = 0
                }
                next
            }

            if (dep_mode == 0) next

            eq = find_top_eq(line)
            if (eq <= 1) {
                print "ERR:" NR ":" line
                next
            }
            lhs = trim(substr(line, 1, eq - 1))
            rhs = trim(substr(line, eq + 1))
            kcnt = parse_dotted_key(lhs, ksegs)
            if (kcnt <= 0 || rhs == "") {
                print "ERR:" NR ":" line
                next
            }

            if (dep_mode == 1) {
                # Inside [dependencies]
                if (substr(rhs, 1, 1) == "{") {
                    # Inline table for bare, quoted, or dotted dep name:
                    # e.g. foo = { path = "..." }, "foo" = { "path" = "..." }, Fidelity.Transport.Contracts = { path = "..." }
                    if (!parse_inline_dep_table(rhs)) {
                        print "ERR:" NR ":" line
                    }
                } else if (kcnt >= 2 && is_known_dep_prop(tolower(ksegs[kcnt]))) {
                    # Dotted property form: foo.path = "...", "foo"."path" = "...", A.B.path = "...", foo.version = "..."
                    prop = tolower(ksegs[kcnt])
                    if (prop == "path") {
                        if (parse_toml_string(rhs, sval) && sval[1] != "") {
                            print "PATH:" sval[1]
                        } else {
                            print "ERR:" NR ":" line
                        }
                    } else if (prop == "features" && substr(rhs, 1, 1) == "[") {
                        d = bracket_delta(rhs)
                        if (d > 0) arr_depth = d
                        else if (d < 0) print "ERR:" NR ":" line
                    } else if (parse_toml_string(rhs, sval) || rhs == "true" || rhs == "false") {
                        # Recognized scalar dependency property
                    } else {
                        print "ERR:" NR ":" line
                    }
                } else if (kcnt == 1 && parse_toml_string(rhs, sval) && sval[1] != "") {
                    # Recognized version-only dependency shorthand (e.g. "foo" = "0.1.0");
                    # dotted unknown properties (e.g. bad.unknown = "value") fall through to ERR!
                } else {
                    print "ERR:" NR ":" line
                }
            } else if (dep_mode == 2) {
                # Inside [dependencies.foo] / [dependencies."foo"] / ["dependencies"."foo"]
                if (kcnt != 1) {
                    print "ERR:" NR ":" line
                } else {
                    prop = tolower(ksegs[1])
                    if (!is_known_dep_prop(prop)) {
                        print "ERR:" NR ":" line
                    } else if (prop == "path") {
                        if (parse_toml_string(rhs, sval) && sval[1] != "") {
                            print "PATH:" sval[1]
                        } else {
                            print "ERR:" NR ":" line
                        }
                    } else if (prop == "features" && substr(rhs, 1, 1) == "[") {
                        d = bracket_delta(rhs)
                        if (d > 0) arr_depth = d
                        else if (d < 0) print "ERR:" NR ":" line
                    }
                }
            }
        }
        END {
            if (arr_depth > 0) {
                print "ERR:" NR ":unterminated array in [dependencies]"
            }
        }
    ' "$fp"
}

# Check whether a manifest path or package name matches a forbidden token.
# Echoes the matching token on match and returns 0; returns 1 if clean.
match_forbidden_dep() {
    local dep_real="$1"
    local dep_raw="$2"
    local dep_name="$3"
    local tok
    for tok in "${FORBID_TOKENS[@]}"; do
        if [[ "$tok" == */ ]]; then
            # Stratum/directory prefix match: must occur at path boundary (^|/)<tok>
            if [[ "$dep_real" == *"/$tok"* || "$dep_raw" == "$tok"* || "$dep_raw" == *"/$tok"* ]]; then
                echo "$tok"
                return 0
            fi
        else
            # Library/namespace token match (case-insensitive) on path or package name
            local tok_lc="${tok,,}"
            local real_lc="${dep_real,,}"
            local raw_lc="${dep_raw,,}"
            local name_lc="${dep_name,,}"
            if [[ "$real_lc" == *"$tok_lc"* || "$raw_lc" == *"$tok_lc"* || "$name_lc" == *"$tok_lc"* ]]; then
                echo "$tok"
                return 0
            fi
        fi
    done
    return 1
}

DEP_VIOLATIONS=0
STRUCT_VIOLATIONS=0
SYM_VIOLATIONS=0
MANIFEST_COUNT=0

declare -A VISITED=()
declare -A ON_STACK=()

echo "=== ClefPak Transitive Closure Audit ==="
echo "Root:   $(fmt_path "$ROOT_REAL")"
echo "Forbid: $FORBID_CSV"
echo "Closure tree:"

walk_manifest() {
    local cur_real="$1"
    local depth="$2"
    local chain="$3"

    local cur_disp
    cur_disp="$(fmt_path "$cur_real")"
    local indent=""
    local d=0
    while [[ $d -lt $depth ]]; do
        indent+="  "
        d=$((d + 1))
    done

    if [[ ! -f "$cur_real" ]]; then
        echo "${indent}- ${cur_disp} [MISSING]"
        echo "FAIL [CLOSURE]: Missing dependency manifest via chain: $chain"
        STRUCT_VIOLATIONS=$((STRUCT_VIOLATIONS + 1))
        return
    fi

    local pkg_name
    pkg_name="$(extract_pkg_name "$cur_real")"
    [[ -z "$pkg_name" ]] && pkg_name="$(basename "$cur_real" .fidproj)"

    if [[ -n "${ON_STACK[$cur_real]+x}" ]]; then
        echo "${indent}- ${cur_disp} [CYCLE]"
        echo "FAIL [CLOSURE]: Dependency cycle detected via chain: $chain"
        STRUCT_VIOLATIONS=$((STRUCT_VIOLATIONS + 1))
        return
    fi

    local already_visited=0
    if [[ -n "${VISITED[$cur_real]+x}" ]]; then
        already_visited=1
        echo "${indent}- ${cur_disp} (${pkg_name}) [visited]"
    else
        VISITED["$cur_real"]=1
        MANIFEST_COUNT=$((MANIFEST_COUNT + 1))
        echo "${indent}- ${cur_disp} (${pkg_name})"
    fi

    # Check forbidden match on non-root nodes (or root if itself forbidden)
    local matched_tok=""
    if matched_tok="$(match_forbidden_dep "$cur_real" "$cur_disp" "$pkg_name")"; then
        echo "FAIL [CLOSURE]: Forbidden dependency matching '$matched_tok' via chain: $chain"
        DEP_VIOLATIONS=$((DEP_VIOLATIONS + 1))
    fi

    # If already expanded previously and no cycle, don't re-walk full subtree
    if [[ $already_visited -eq 1 ]]; then
        return
    fi

    ON_STACK["$cur_real"]=1
    local cur_dir
    cur_dir="$(dirname "$cur_real")"

    while IFS= read -r dep_rec; do
        [[ -z "$dep_rec" ]] && continue
        if [[ "$dep_rec" == ERR:* ]]; then
            local err_detail="${dep_rec#ERR:}"
            echo "FAIL [CLOSURE]: Unrecognized or unsupported dependency declaration in ${cur_disp}:${err_detail}"
            STRUCT_VIOLATIONS=$((STRUCT_VIOLATIONS + 1))
            continue
        fi
        if [[ "$dep_rec" != PATH:* ]]; then
            continue
        fi
        local dep_raw="${dep_rec#PATH:}"
        [[ -z "$dep_raw" ]] && continue
        local dep_real
        if [[ "$dep_raw" == /* ]]; then
            dep_real="$(realpath -m "$dep_raw")"
        else
            dep_real="$(realpath -m "$cur_dir/$dep_raw")"
        fi
        local dep_disp
        dep_disp="$(fmt_path "$dep_real")"
        local next_chain="$chain -> $dep_disp"
        walk_manifest "$dep_real" $((depth + 1)) "$next_chain"
    done < <(extract_dep_paths "$cur_real")

    unset 'ON_STACK[$cur_real]'
}

ROOT_DISP="$(fmt_path "$ROOT_REAL")"
walk_manifest "$ROOT_REAL" 0 "$ROOT_DISP"

# Optional native ELF symbol-table audit via nm (B1 & B3)
ELF_SYM_COUNT=0
if [[ -n "$BINARY_ARG" ]]; then
    echo "=== Native ELF Symbol-Table Audit ==="
    echo "Binary: $BINARY_ARG"

    NM_OUT=""
    NM_OK=0
    if NM_OUT="$(nm -C "$BINARY_ARG" 2>/dev/null)"; then
        NM_OK=1
    elif NM_OUT="$(nm "$BINARY_ARG" 2>/dev/null)"; then
        NM_OK=1
    else
        NM_OK=0
        NM_OUT=""
    fi

    # B1: Always check ELF_SYM_COUNT unconditionally even when nm exits 0 with empty stdout (stripped binary).
    ELF_SYM_COUNT="$(printf '%s\n' "$NM_OUT" | awk '
        {
            line = $0
            sub(/\r$/, "", line)
            if (match(line, /^[[:space:]]*([0-9A-Fa-f]+[[:space:]]+)?[A-Za-z?][[:space:]]+/)) {
                sym = substr(line, RLENGTH + 1)
                if (sym != "") c++
            }
        }
        END { print c + 0 }
    ')"

    if [[ "$ELF_SYM_COUNT" -eq 0 ]]; then
        if [[ $NM_OK -eq 0 ]]; then
            echo "FAIL [ELF-SYM]: Zero symbols found in $BINARY_ARG (nm failed or stripped/empty binary)"
        else
            echo "FAIL [ELF-SYM]: Zero symbols found in $BINARY_ARG (cannot certify stripped/empty binary)"
        fi
        STRUCT_VIOLATIONS=$((STRUCT_VIOLATIONS + 1))
    else
        # B3: Match complete symbol names (never $NF) with explicit namespace/module boundaries
        # and full Libssl/EVP/OpenSSL coverage.
        SYM_AUDIT_OUT="$(printf '%s\n' "$NM_OUT" | awk -v forbid_csv="$FORBID_CSV" '
            function escape_ere(s,    out, i, ch) {
                out = ""
                for (i = 1; i <= length(s); i++) {
                    ch = substr(s, i, 1)
                    if (ch ~ /[\.\^\$\*\+\?\(\)\[\]\{\}\|\\]/) out = out "\\" ch
                    else out = out ch
                }
                return out
            }
            BEGIN {
                n_tok = split(forbid_csv, raw_toks, ",")
                rule_cnt = 0
                for (i = 1; i <= n_tok; i++) {
                    t = raw_toks[i]
                    gsub(/^[[:space:]]+|[[:space:]]+$/, "", t)
                    if (t == "") continue
                    tl = tolower(t)
                    if (t == "Net/") {
                        rule_cnt++
                        r_tok[rule_cnt] = t
                        r_pat[rule_cnt] = "(Fidelity(_|\\.|::)Transport(_|\\.|::)Net(_|\\.|::|$)|(^|_)io_uring(_|$)|(^|[_.:])(PosixNet|UnikernelIp|NetSockets|HostTls|Tls13|TlsHandshake|TlsRecord)([A-Z0-9_.:(]|$))"
                        r_ci[rule_cnt] = 0
                    } else if (t == "Tls/") {
                        rule_cnt++
                        r_tok[rule_cnt] = t
                        r_pat[rule_cnt] = "(Fidelity(_|\\.|::)Transport(_|\\.|::)(Net(_|\\.|::))?Tls(_|\\.|::|$)|(^|[_.:])(HostTls|Tls13|TlsHandshake|TlsRecord)([A-Z0-9_.:(]|$))"
                        r_ci[rule_cnt] = 0
                    } else if (t == "Quic/") {
                        rule_cnt++
                        r_tok[rule_cnt] = t
                        r_pat[rule_cnt] = "(Fidelity(_|\\.|::)Transport(_|\\.|::)Quic(_|\\.|::|$)|(^|[_.:])(QuicConn|QuicStream|QuicPacket|QuicTransport)([A-Z0-9_.:(]|$))"
                        r_ci[rule_cnt] = 0
                    } else if (t == "Protocols/") {
                        rule_cnt++
                        r_tok[rule_cnt] = t
                        r_pat[rule_cnt] = "(Fidelity(_|\\.|::)Transport(_|\\.|::)Protocols(_|\\.|::|$)|(^|[_.:])(Protobuf|MoqTrack|MoqRelay|MoqSession|MoqObject)([A-Z0-9_.:(]|$))"
                        r_ci[rule_cnt] = 0
                    } else if (t == "Http/") {
                        rule_cnt++
                        r_tok[rule_cnt] = t
                        r_pat[rule_cnt] = "(Fidelity(_|\\.|::)Transport(_|\\.|::)Http(_|\\.|::|$)|(^|[_.:])(Http1|Http2|Http3|HttpRequest|HttpResponse|HttpServer|HttpClient|WebTransport|WebSocket|Grpc)([A-Z0-9_.:(]|$))"
                        r_ci[rule_cnt] = 0
                    } else if (tl == "libssl") {
                        rule_cnt++
                        r_tok[rule_cnt] = t
                        r_pat[rule_cnt] = "(libssl|(^|_)ssl_(read|write|free|new|connect|accept|shutdown|get_error|ctx_)|(^|_)evp_|(^|_)openssl_)"
                        r_ci[rule_cnt] = 1
                    } else if (tl == "safessl" || tl == "safrssl") {
                        rule_cnt++
                        r_tok[rule_cnt] = t
                        r_pat[rule_cnt] = "(safessl|safrssl)"
                        r_ci[rule_cnt] = 1
                    } else if (substr(t, length(t), 1) == "/") {
                        base = substr(t, 1, length(t) - 1)
                        n_seg = split(base, segs, "/")
                        ns_pat = ""
                        for (s = 1; s <= n_seg; s++) {
                            if (segs[s] == "") continue
                            seg_e = escape_ere(segs[s])
                            if (ns_pat == "") ns_pat = seg_e
                            else ns_pat = ns_pat "(_|\\.|::)" seg_e
                        }
                        if (ns_pat != "") {
                            rule_cnt++
                            r_tok[rule_cnt] = t
                            r_pat[rule_cnt] = "(Fidelity(_|\\.|::)Transport(_|\\.|::)" ns_pat "(_|\\.|::|$))"
                            r_ci[rule_cnt] = 0
                        }
                    } else {
                        rule_cnt++
                        r_tok[rule_cnt] = t
                        r_pat[rule_cnt] = escape_ere(tl)
                        r_ci[rule_cnt] = 1
                    }
                }
            }
            {
                line = $0
                sub(/\r$/, "", line)
                if (!match(line, /^[[:space:]]*([0-9A-Fa-f]+[[:space:]]+)?[A-Za-z?][[:space:]]+/)) next
                sym = substr(line, RLENGTH + 1)
                if (sym == "") next
                sym_lc = tolower(sym)
                for (r = 1; r <= rule_cnt; r++) {
                    target = (r_ci[r] == 1) ? sym_lc : sym
                    if (target ~ r_pat[r]) {
                        printf "FAIL [ELF-SYM]: Forbidden symbol '\''%s'\'' matched rule '\''%s'\''\n", sym, r_tok[r]
                    }
                }
            }
        ')"

        if [[ -n "$SYM_AUDIT_OUT" ]]; then
            echo "$SYM_AUDIT_OUT"
            SYM_VIOLATIONS="$(printf '%s\n' "$SYM_AUDIT_OUT" | wc -l | tr -d '[:space:]')"
        fi
    fi
fi

TOTAL_VIOLATIONS=$((DEP_VIOLATIONS + SYM_VIOLATIONS + STRUCT_VIOLATIONS))

if [[ $TOTAL_VIOLATIONS -gt 0 ]]; then
    echo "FAIL: Profile closure audit failed ($MANIFEST_COUNT manifests walked, $DEP_VIOLATIONS forbidden dependency violation(s), $SYM_VIOLATIONS forbidden ELF symbol violation(s), $STRUCT_VIOLATIONS structural error(s))."
    exit 1
fi

if [[ -n "$BINARY_ARG" ]]; then
    echo "PASS: Profile closure audit clean ($MANIFEST_COUNT manifests in transitive closure, 0 forbidden dependencies, $ELF_SYM_COUNT ELF symbols audited, 0 forbidden symbols)."
else
    echo "PASS: Profile closure audit clean ($MANIFEST_COUNT manifests in transitive closure, 0 forbidden dependencies)."
fi
exit 0
