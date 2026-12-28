#!/usr/bin/env bash
# Discriminating positive, exact-reason negative, and fault-injection tests for
# scripts/check-stratification.sh (Fidelity.Transport #1, zero Python).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHECKER="$REPO_ROOT/scripts/check-stratification.sh"
TMPDIR="$(mktemp -d -t tr_guardrails_XXXXXX)"
trap 'rm -rf "$TMPDIR"' EXIT

make_clean_fixture() {
    local base="$1"
    mkdir -p "$base/src/Contracts" "$base/src/Link/Serial" "$base/src/Net/Sockets" \
             "$base/src/Net/Tls/Contracts" "$base/src/Net/Tls/HostTls"

    cat > "$base/src/Contracts/Fidelity.Transport.Contracts.fidproj" <<'EOF'
[package]
name = "Fidelity.Transport.Contracts"
version = "0.1.0"
[build]
output_kind = "library"
sources = ["Stub.clef"]
EOF
    printf 'module Stub\nlet x = 1\n' > "$base/src/Contracts/Stub.clef"

    cat > "$base/src/Link/Serial/Fidelity.Transport.Link.Serial.fidproj" <<'EOF'
[package]
name = "Fidelity.Transport.Link.Serial"
version = "0.1.0"
[dependencies]
"Fidelity.Transport.Contracts" = { path = "../../Contracts/Fidelity.Transport.Contracts.fidproj" }
[build]
output_kind = "library"
sources = ["Serial.clef"]
EOF
    printf 'module Serial\nlet s = 1\n' > "$base/src/Link/Serial/Serial.clef"

    cat > "$base/src/Net/Sockets/Fidelity.Transport.Net.Sockets.fidproj" <<'EOF'
[package]
name = "Fidelity.Transport.Net.Sockets"
version = "0.1.0"
[dependencies]
"Fidelity.Transport.Contracts" = { path = "../../Contracts/Fidelity.Transport.Contracts.fidproj" }
[build]
output_kind = "library"
sources = ["Sockets.clef"]
EOF
    printf 'module Sockets\nlet n = 1\n' > "$base/src/Net/Sockets/Sockets.clef"

    cat > "$base/src/Net/Tls/Contracts/Fidelity.Transport.Net.Tls.Contracts.fidproj" <<'EOF'
[package]
name = "Fidelity.Transport.Net.Tls.Contracts"
version = "0.1.0"
[dependencies]
"Fidelity.Transport.Contracts" = { path = "../../../Contracts/Fidelity.Transport.Contracts.fidproj" }
[build]
output_kind = "library"
sources = ["TlsContracts.clef"]
EOF
    printf 'module TlsContracts\nlet t = 1\n' > "$base/src/Net/Tls/Contracts/TlsContracts.clef"

    cat > "$base/src/Net/Tls/HostTls/Fidelity.Transport.Net.Tls.HostTls.fidproj" <<'EOF'
[package]
name = "Fidelity.Transport.Net.Tls.HostTls"
version = "0.1.0"
[dependencies]
"Fidelity.Transport.Net.Tls.Contracts" = { path = "../Contracts/Fidelity.Transport.Net.Tls.Contracts.fidproj" }
[build]
output_kind = "library"
sources = ["HostTls.clef"]
EOF
    printf 'module HostTls\nlet h = 1\n' > "$base/src/Net/Tls/HostTls/HostTls.clef"
}

assert_case() {
    local name="$1" expect_rc="$2" expect_tok="$3" target="$4"
    set +e
    local out
    out="$(bash "$CHECKER" "$target" 2>&1)"
    local rc=$?
    set -e
    if [[ $rc -ne $expect_rc ]] || [[ "$out" != *"$expect_tok"* ]]; then
        echo "TEST FAILED [$name]: expected rc=$expect_rc token='$expect_tok', got rc=$rc"
        echo "$out"
        exit 1
    fi
    echo "PASS [$name]: rc=$rc, matched '$expect_tok'"
}

# 1. Live repo positive control
assert_case "live-repo-positive" 0 "PASS:" "$REPO_ROOT"

# 2. Clean fixture positive control
make_clean_fixture "$TMPDIR/clean"
assert_case "clean-fixture-positive" 0 "PASS:" "$TMPDIR/clean"

# 3. Exact-reason negative: Link/Serial -> Net/Sockets upward DAG (TR-002)
make_clean_fixture "$TMPDIR/neg_dag"
sed -i 's|\[build\]|"Fidelity.Transport.Net.Sockets" = { path = "../../Net/Sockets/Fidelity.Transport.Net.Sockets.fidproj" }\n[build]|' \
    "$TMPDIR/neg_dag/src/Link/Serial/Fidelity.Transport.Link.Serial.fidproj"
assert_case "neg-dag-TR-002" 1 "FAIL [TR-002]:" "$TMPDIR/neg_dag"

# 4. Exact-reason negative: SafeSSL package dependency (TR-013)
make_clean_fixture "$TMPDIR/neg_safessl"
sed -i 's|\[build\]|"SafeSSL.Tls13" = { path = "../../../../SafeSSL/src/Tls13/SafeSSL.Tls13.fidproj" }\n[build]|' \
    "$TMPDIR/neg_safessl/src/Net/Tls/HostTls/Fidelity.Transport.Net.Tls.HostTls.fidproj"
assert_case "neg-safessl-TR-013" 1 "FAIL [TR-013]:" "$TMPDIR/neg_safessl"

# 5a. Exact-reason negative: *.farscape.toml alone (TR-003)
make_clean_fixture "$TMPDIR/neg_farscape"
printf '[package]\n' > "$TMPDIR/neg_farscape/src/Net/Sockets/posix.farscape.toml"
assert_case "neg-farscape-toml-TR-003" 1 "FAIL [TR-003]:" "$TMPDIR/neg_farscape"

# 5b. Exact-reason negative: [<FidelityExtern>] alone (TR-003)
make_clean_fixture "$TMPDIR/neg_extern"
printf 'module Sockets\n[<FidelityExtern("c", "socket")>]\nval c_sock () : int\n' > "$TMPDIR/neg_extern/src/Net/Sockets/Sockets.clef"
assert_case "neg-extern-TR-003" 1 "FAIL [TR-003]:" "$TMPDIR/neg_extern"

# 5c. Exact-reason negative: cross-stratum [build].sources smuggling (TR-002)
make_clean_fixture "$TMPDIR/neg_smuggle"
sed -i 's|\["Stub.clef"\]|["Stub.clef", "../Net/Sockets/Sockets.clef"]|' \
    "$TMPDIR/neg_smuggle/src/Contracts/Fidelity.Transport.Contracts.fidproj"
assert_case "neg-src-smuggle-TR-002" 1 "FAIL [TR-002]:" "$TMPDIR/neg_smuggle"

# 5d. Exact-reason negative: [<FidelityExtern>] inside tests/ (TR-003)
make_clean_fixture "$TMPDIR/neg_tests_ext"
mkdir -p "$TMPDIR/neg_tests_ext/tests"
printf 'module BadTest\n[<FidelityExtern("c", "puts")>]\nval p () : int\n' > "$TMPDIR/neg_tests_ext/tests/BadTest.clef"
assert_case "neg-tests-extern-TR-003" 1 "FAIL [TR-003]:" "$TMPDIR/neg_tests_ext"

# 5e. Exact-reason negative: SafeSSL inside tests/*.fidproj (TR-013)
make_clean_fixture "$TMPDIR/neg_tests_ss"
mkdir -p "$TMPDIR/neg_tests_ss/tests"
printf '[package]\nname = "Bad"\n[dependencies]\nSafeSSL = { path = "../SafeSSL.fidproj" }\n' > "$TMPDIR/neg_tests_ss/tests/BadTest.fidproj"
assert_case "neg-tests-safessl-TR-013" 1 "FAIL [TR-013]:" "$TMPDIR/neg_tests_ss"

# 6. Fault-injection negative: C [link] block in HostTls .fidproj (TR-003)
make_clean_fixture "$TMPDIR/fault_link"
printf '\n[link]\nlibraries = ["ssl", "crypto"]\n' >> "$TMPDIR/fault_link/src/Net/Tls/HostTls/Fidelity.Transport.Net.Tls.HostTls.fidproj"
assert_case "fault-link-TR-003" 1 "FAIL [TR-003]:" "$TMPDIR/fault_link"

# 7. Fault-injection negative: runtime ITransport interface in Contracts (TR-005)
make_clean_fixture "$TMPDIR/fault_itransport"
printf 'module Stub\ntype ITransport = interface end\n' > "$TMPDIR/fault_itransport/src/Contracts/Stub.clef"
assert_case "fault-itransport-TR-005" 1 "FAIL [TR-005]:" "$TMPDIR/fault_itransport"

# 8. Policy negative: forbidden Python file anywhere in repo (including inside build/)
make_clean_fixture "$TMPDIR/neg_python"
mkdir -p "$TMPDIR/neg_python/build"
printf 'print("nope")\n' > "$TMPDIR/neg_python/build/helper.py"
assert_case "neg-no-python-in-build" 1 "FAIL [POLICY-NO-PYTHON]:" "$TMPDIR/neg_python"

# 9. Spaced TOML headers & single-quoted dependency path & string-literal "///{" evasion tests
make_clean_fixture "$TMPDIR/neg_spaced_toml"
printf '\n[ link ]\nlibraries = ["ssl"]\n' >> "$TMPDIR/neg_spaced_toml/src/Net/Tls/HostTls/Fidelity.Transport.Net.Tls.HostTls.fidproj"
assert_case "neg-spaced-link-TR-003" 1 "FAIL [TR-003]:" "$TMPDIR/neg_spaced_toml"

make_clean_fixture "$TMPDIR/neg_single_quote"
sed -i "s|\[build\]|\"Fidelity.Transport.Net.Sockets\" = { path = '../../Net/Sockets/Fidelity.Transport.Net.Sockets.fidproj' }\n[build]|" \
    "$TMPDIR/neg_single_quote/src/Link/Serial/Fidelity.Transport.Link.Serial.fidproj"
assert_case "neg-single-quote-dag-TR-002" 1 "FAIL [TR-002]:" "$TMPDIR/neg_single_quote"

make_clean_fixture "$TMPDIR/neg_str_comment_evasion"
printf 'module Sockets\nlet s = "///{"\n[<FidelityExtern("c", "socket")>]\nval c_sock () : int\n' > "$TMPDIR/neg_str_comment_evasion/src/Net/Sockets/Sockets.clef"
assert_case "neg-string-comment-evasion-TR-003" 1 "FAIL [TR-003]:" "$TMPDIR/neg_str_comment_evasion"

make_clean_fixture "$TMPDIR/neg_tests_src_smuggle"
mkdir -p "$TMPDIR/neg_tests_src_smuggle/tests"
printf '[package]\nname = "Bad"\n[build]\nsources = ["../../SafeSSL/src/Tls13/Tls13.clef"]\n' > "$TMPDIR/neg_tests_src_smuggle/tests/Bad.fidproj"
assert_case "neg-tests-src-smuggle-TR-013" 1 "FAIL [TR-013]:" "$TMPDIR/neg_tests_src_smuggle"

echo "ALL 16 GUARDRAIL CONTROLS PASSED."
exit 0
