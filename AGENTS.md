# Fidelity.Transport - Agent Rules, Anti-Drift Contract & Architectural Authority

- **Repository Role:** Unified, Apache-2.0, **100% Pure-NTU Clef** transport, local IPC, serial/radio link, networking, strict post-quantum TLS 1.3, QUIC, Protobuf, MoQ, HTTP/1.1-3, WebSocket, WebTransport, gRPC/ConnectRPC, and ClefPak-sliceable target profile pillar for the Fidelity Framework.
- **Governing Authority:**
  - Repo Forgejo Wiki: `Architectural Decision Ledger` (`TR-001` through `TR-026`), `System Architecture and Stratification`, and `Delivery Roadmap`.
  - Normative Clef Specification (`$SpecRoot` / `clef-lang-spec`): `barewire-representation.md`, `access-kinds.md`, `memory-regions.md`, `platform-bindings.md`, `ffi-boundary.md`, `dcont-representation.md`, `scheduler-contract.md`.
- **Hard Architectural Invariants:**
  1. **Zero Farscape / FFI Inside `Fidelity.Transport` (`TR-003`):** ZERO `*.farscape.toml`, ZERO `Generated/*.clef`, ZERO `[<FidelityExtern>]`, and ZERO `[link]` C library stanzas anywhere in this repository. All OS/kernel bindings live in `Fidelity.Platform/Environments/<OS>/<Arch>/Bindings/`; third-party C library bindings live in dedicated thin Farscape repos outside `Fidelity.Transport`.
  2. **Strict One-Way Stratification DAG (`TR-002`):** `Contracts` -> `Framing` -> `Local`/`Link` (zero IP/TLS/QUIC/HTTP) -> `Net` (zero HTTP) -> `Quic` (zero HTTP) -> `Protocols` (zero HTTP) -> `Http` -> `Profiles`. Enforced mechanically by `scripts/check-stratification.sh` (zero Python anywhere in this repository).
  3. **Zero Runtime `ITransport` Polymorphism (`TR-005`):** Transport selection occurs at compile time via `.fidproj` dependencies and ClefPak source slicing.
  4. **Strict PQ and PQ-Hybrid Everywhere (`TR-013`, `CRYPTO-ADL-S02`, `CRYPTO-ADL-17`):** `X25519MLKEM768` hybrid and pure `ML-KEM-768`/`1024` key exchange exclusively; PQ-only authentication (`ML-DSA`, `SLH-DSA`, `FN-DSA`, `PLANTS` MTC). Zero classical-only key exchange, zero classical RSA/ECDSA verification, zero classical fallback anywhere (including `Net/Tls/HostTls/`).
  5. **Standalone `SafeSSL` Boundary (`TR-013`):** Zero `.fidproj` or package dependency on `SafeSSL`. Owner-authorized Apache-2.0 source reuse of proven Pure-NTU TLS 1.3 state-machine code into `src/Net/Tls/Native/` imports `Fidelity.Cryptography` exclusively.
  6. **Pure-NTU Clef Hygiene:** Native RFC 0008 syntax (`ReadOnlyView<int>`/`View<int>` octets per `CRYPTO-ADL-12`, zero width-named types `CCS8706`, zero literal suffixes `CCS8018`, zero native exceptions `CCS8300`, zero raw pointers, zero literal tabs `CLEF2009`, zero Python scripts).
  7. **Keep `AGENTS.md` and `CLAUDE.md` byte-identical.**
- **Mandatory Verification:**
  - `bash scripts/check-stratification.sh` and `bash scripts/test-guardrails.sh`
  - `clef compile <proj.fidproj> --check-only --no-cache --emit-dossier <out.json>` (`obligationsViolated == 0`, `contractsRefuted == 0`)
  - `clef check <proj.fidproj> --analysis --no-cache --diag-format json`
  - `clef build --no-cache <test.fidproj>` and live native test execution
