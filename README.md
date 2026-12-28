# Fidelity.Transport

Unified, **100% Pure-NTU Clef**, **100% Apache-2.0**, ClefPak-sliceable master transport pillar for the **Fidelity Framework** and **Clef**, consolidating and superseding `Fidelity.IO` and `Fidelity.Http`.

`Fidelity.Transport` spans eight strict strata from zero-copy byte/stream contracts and sans-IO framing through zero-network local IPC, bare-metal MCU serial and wireless radio links, multi-ring Linux `io_uring` and portable sockets, Firecracker `virtio-net` unikernel IP, strict post-quantum and PQ-hybrid TLS 1.3, two-phase sans-IO QUIC, non-HTTP wire protocols (`Protobuf`, `Moq`), and HTTP/1.1/2/3, WebSocket, WebTransport, gRPC/ConnectRPC, and lean `Server`/`Client` runtimes.

---

## Core Architectural Pillars

* **Unified Master Pillar & ClefPak Source-Level Slicing (`TR-001`, `TR-002`):** Mirrors **[Fidelity.Platform](https://forge.brdpt.dev/FidelityFramework/Fidelity.Platform)** and **[Fidelity.Cryptography](https://forge.brdpt.dev/FidelityFramework/Fidelity.Cryptography)** as one of the six Apache-2.0 Fidelity Framework master pillars (`Fidelity.Platform`, `BAREWire`, `Fidelity.Data`, `Fidelity.Cryptography`, `Fidelity.Transport`, `Fidelity.UI`). Because **ClefPak** slices strictly the source-level `.fidproj` sub-trees referenced by an application with zero assembly or DLL bloat, one stratified repository provides one-stop governance, atomic single-repo cross-stratum tranches, and crisp conceptual discovery while guaranteeing identical compile-time pay-only-for-what-you-import isolation.
* **100% Pure-NTU Clef & Zero-Farscape Binding Boundary (`TR-003`):** `Fidelity.Transport` contains **zero** `.farscape.toml` manifests, **zero** `Generated/*.clef` files, **zero** hand-written `[<FidelityExtern>]` declarations, and **zero** C `[link] libraries` blocks. All OS and kernel Farscape bindings (`PosixNet`, `PosixIpc`, `PosixSys`, Linux `IoUring`/`liburing-ffi`, `Termios`, `Win32`, and host OS Option A2 non-variadic `Libssl`) consolidate upstream in `Fidelity.Platform/Environments/<OS>/<Arch>/Bindings/`, retiring 6 duplicate POSIX binding copies across `Fidelity.Platform`, `twelve-dollar-server-challenge`, `HelloFHE`, `Fidelity.CloudEdge`, `ClefCloudCLI`, and `SafeSSL`. External third-party C library bindings (`Fidelity.libftdi`, `Fidelity.WebKit`, and temporary Phase 1 C QUIC bindings such as `Fidelity.ngtcp2`/`Fidelity.picoquic`) live in dedicated thin Farscape binding repositories strictly outside `Fidelity.Transport`.
* **Strict PQ & PQ-Hybrid TLS 1.3 Everywhere (`TR-013`, `CRYPTO-ADL-S02`, `CRYPTO-ADL-17`):** Key exchange uses **`X25519MLKEM768` (RFC 10024 PQ hybrid)** and **pure `ML-KEM-768` / `ML-KEM-1024`** exclusively (`X25519` strictly inside the PQ-hybrid combiner). Peer authentication is post-quantum exclusively (`ML-DSA`, `SLH-DSA`, `FN-DSA`, `PLANTS` MTC, and `FN-DSA` edge anchors such as `CloudEdgeFnDsaAnchor.clef` / `FnDsaVerifyMcu`). Zero classical-only key exchange, zero classical RSA/ECDSA/Ed25519 WebPKI verification, and zero classical fallback exist anywhere in `Fidelity.Transport`. Standalone `SafeSSL` is never a software dependency of `Fidelity.Transport`; under the owner's 2026-12-27 license grant, `Net/Tls/Native/` copies and adapts proven Pure-NTU TLS 1.3 handshake, record-layer, key-schedule, and RFC 9001 QUIC crypto-frame mechanics from `SafeSSL/src/Tls13/*` under Apache-2.0 directly over `Fidelity.Cryptography`. Optional `Net/Tls/HostTls/` imports `Fidelity.Platform/.../Bindings/Libssl/` solely for delegating to an externally deployed PQ-enforcing host OS `libssl` and PQ trust store.
* **Primary Immediate Workload (`Profiles/CloudflareContainer/`, `TR-024`):** Clef-built `linux/amd64` containers deployed in **Cloudflare Containers** communicating bidirectionally with Workers, Durable Objects, R2, D1, KV, Queues, and Calls:
  * **Inbound (`container.tcpPort`):** `Http/Server/` runs the cherry-picked `twelve-dollar-server-challenge` multi-ring `io_uring` + single-pass SIMD HTTP/1.1 + `txArena` coalescing + `[<BitPacked>]` SoA engine alongside rewritten Pure-NTU `Http/WebSocket/` binary `BAREWire` framing, `/health` readiness, and control-plane-immune `signalfd` `SIGTERM` graceful drain.
  * **Outbound:** `Http/Client/` (promoted Option A2 `HttpTransport.clef` + injected `HttpSendFn`) + `Http/WebSocket/` (DO Hibernating WebSockets with strict wire-delivery vs. durable-admission receipt separation) + `Http/Grpc/` (`ConnectRPC` / `gRPC-Web` / `gRPC`) + `Quic/` dial Cloudflare resources over strict PQ-only Apache-2.0 `Net/Tls/Native/`, consolidating all five production Cloudflare IO patterns from `Fidelity.CloudEdge`, `Fidelity.CloudEdge.Actor`, and `Conclave`.
* **`Fidelity.Platform/Protocols/` Promotion vs. Retention (`TR-006`):** `Protocols/{Http,WebSocket,Radio}` promote cleanly into `Fidelity.Transport` (`Http/{Core,Http1,WebSocket}` and `Link/Radio`), while `Protocols/Virtio` (MMIO/PCI virtqueue bus contract) and `Hardware/Silicon/Radio` (silicon/transceiver/antenna hardware inventory) remain in `Fidelity.Platform`.
* **Lean Standard Library, Sans-IO Codecs, Zero Runtime `ITransport`, Zero C Callbacks (`TR-004`, `TR-005`, `TR-018`):** Follows Go `net/http` and Rust `hyper` discipline over bounded `CRYPTO-ADL-12` views and sticky `Cursor.Fault`, excluding callback-driven C libraries (`libnghttp2`), runtime `ITransport` polymorphism, and MVC/ORM framework sprawl.

---

## Stratified Architecture (`Strata 0..7`, One-Way ClefPak DAG)

```mermaid
flowchart TB
    subgraph Upstream["Upstream Apache-2.0 Master Pillars & External Binding Repos"]
        direction LR
        BW["BAREWire<br/>Envelope, Region, View,<br/>BufferSchema, .opcat, Cursor.Fault"]
        FP["Fidelity.Platform<br/>Hardware, Silicon/Radio, Virtio,<br/>Environments/.../Bindings/<br/>(PosixNet, PosixIpc, IoUring, Termios, Win32, Libssl)"]
        FD["Fidelity.Data<br/>SpanScanner (fdFindByte1)<br/>& JSON/TOML/CSV/YAML/XML/MD"]
        FC["Fidelity.Cryptography<br/>(CRYPTO-ADL-S02/17 PQ-Only)<br/>Tls13Hkdf, MlKem, X25519 (hybrid),<br/>AEAD, MlDsa, SlhDsa, FnDsa, MTC, Blake3, Md5"]
        EXT["External Thin Binding Repos<br/>(Outside Fidelity.Transport, TR-003)<br/>Fidelity.libftdi, Fidelity.WebKit,<br/>Phase 1 Fidelity.ngtcp2 / picoquic"]
        BW ~~~ FP ~~~ FD ~~~ FC ~~~ EXT
    end

    subgraph Transport["Fidelity.Transport (100% Pure-NTU Clef, 100% Apache-2.0, Zero Farscape Inside Repo)"]
        direction TB
        S01["Strata 0 and 1: Contracts/ -> Framing/<br/>Zero-Copy Views, Drain, Timer, Cursor.Fault, BAREWire (+ PQ Auth), COBS+CRC"]
        subgraph S2["Strata 2A & 2B (Zero Net / Quic / Protocols / Http Closure)"]
            direction LR
            S2A["Local/{Pipes,Vsock,Ring}/<br/>AF_UNIX, virtio-vsock, BufferSchema Rings"]
            S2B["Link/{Serial,Radio}/<br/>MCU UART/USB-CDC, BLE, Wi-Fi, LoRa/LoRaWAN"]
        end
        S3["Stratum 3: Net/{Sockets,UnikernelIp,Tls/{Contracts,Native,HostTls}}/<br/>Multi-Ring io_uring, Option A2 poll(2), virtio-net IP/UDP, Strict PQ TLS 1.3"]
        S4["Stratum 4: Quic/{Contracts,Native}/<br/>RFC 9000/9001/9002 + RFC 9221 Datagrams (Phase 1 External -> Phase 2 Native)"]
        S5["Stratum 5: Protocols/{Protobuf,Moq}/<br/>Compile-Time .proto Codegen & MoQ Zero-Copy Fan-Out (Zero Http Closure)"]
        S6["Stratum 6: Http/{Core,Http1,Http2,Http3,WebSocket,WebTransport,Grpc,Server,Client}/<br/>SIMD Http1, Pure Http2/Http3, Rewritten WS, WebTransport, gRPC, txArena Server, Option A2 Client"]
        S7["Stratum 7: Profiles/{CloudflareContainer,Host_Server_IoUring,Unikernel_Edge,Host_Moq_Relay,Host_Ipc_Default,MCU_Serial_Radio}/"]
        S01 --> S2A
        S01 --> S2B
        S01 --> S3
        S3 --> S4
        S01 --> S5
        S4 --> S5
        S3 --> S6
        S4 --> S6
        S5 --> S6
        S2A --> S7
        S2B --> S7
        S3 --> S7
        S4 --> S7
        S5 --> S7
        S6 --> S7
    end

    Upstream ==>|"One-Way Apache-2.0 DAG"| Transport

    classDef up fill:#2a2a2a,stroke:#888,color:#ddd;
    classDef p1 fill:#1a2a3a,stroke:#48a,color:#cdf;
    classDef p2 fill:#1a3333,stroke:#4aa,color:#cff;
    classDef p3 fill:#2e2440,stroke:#a7f,color:#edf;
    classDef p4 fill:#1e3624,stroke:#6b7,color:#dfd;
    class BW,FP,FD,FC,EXT up;
    class S01 p1;
    class S2A,S2B,S3,S4 p2;
    class S5,S6 p3;
    class S7 p4;
```

### Selecting a ClefPak Profile in `.fidproj`

Applications import strictly the `.fidproj` sub-tree required for their target (for example, the primary bidirectional Cloudflare Container workload):

```toml
[dependencies]
platform = { path = "../Fidelity.Platform/Profiles/Linux_x86_64_Default/Fidelity.Platform.fidproj" }
transport = { path = "../Fidelity.Transport/Profiles/CloudflareContainer/Fidelity.Transport.Profile.fidproj" }
```

```text
Fidelity.Transport/            # 100% Pure-NTU Clef: ZERO .farscape.toml, ZERO [<FidelityExtern>], ZERO [link] blocks
  Contracts/                   # Stratum 0: View<byte>/ReadOnlyView<byte> streams, datagrams, timers, drain, Cursor.Fault, DCont
  Framing/                     # Stratum 1: Sans-IO BAREWire Envelope (+ HelloFHE PQ auth), COBS+CRC32C/16, delimited
  Local/                       # Stratum 2A (Zero Link / Net / Quic / Protocols / Http):
    Pipes/                     #   AF_UNIX (HelloFHE), POSIX FIFOs, Win32 Pipes, writeFdAll, signalfd
    Vsock/                     #   Firecracker virtio-vsock host <-> unikernel channel
    Ring/                      #   Zero-copy SPSC/MPSC shared-memory rings (BufferSchema + Atomic / Split32Seqlock)
  Link/                        # Stratum 2B (Zero Local / Net / Quic / Protocols / Http):
    Serial/                    #   MCU UART MMIO, USB-CDC, host termios/Win32 COM, Fidelity.libftdi adapter
    Radio/                     #   Pure wireless state machines (BLE, Wi-Fi, LoRa/LoRaWAN; RF silicon stays in Fidelity.Platform)
  Net/                         # Stratum 3 (Zero Local / Link / Quic / Protocols / Http):
    Sockets/                   #   Multi-ring io_uring (PBUF_RING, 16x512 KiB TX slabs, 393k slots) + Option A2 poll + signalfd
    UnikernelIp/               #   Minimal sans-IO IPv4/IPv6 + UDP + ARP/NDP + DHCP + DNS + optional TCP over virtio-net
    Tls/
      Contracts/               #   Callback-free PQ-only sans-IO TLS 1.3 + RFC 9001 QUIC crypto-hook contract
      Native/                  #   Primary Apache-2.0 Pure-NTU PQ TLS 1.3 over Fidelity.Cryptography (X25519MLKEM768/ML-KEM + PQ auth)
      HostTls/                 #   Optional PQ-enforcing host adapter via Fidelity.Platform Bindings/Libssl (zero classical fallback)
  Quic/                        # Stratum 4 (Zero Local / Link / Protocols / Http):
    Contracts/                 #   Pure sans-IO RFC 9000/9001/9002/9221 facade (+ Phase 1 external thin binding repo adapter)
    Native/                    #   Phase 2 native Apache-2.0 Pure-NTU PQ QUIC over Net/Tls/Native
  Protocols/                   # Stratum 5 (Zero Http):
    Protobuf/                  #   Compile-time .proto -> Clef types + zero-copy View<byte> codecs with sticky Cursor.Fault
    Moq/                       #   MoQ Transport Track/Group/Object framing + Olivier/Arena/Boyland zero-copy fan-out
  Http/                        # Stratum 6 (Strictly One-Way Over Strata 0..5):
    Core/                      #   Promoted HttpTypes & GzipInflate, cherry-picked UtcClock & RespSpan, HeaderView, UriView
    Http1/                     #   SIMD fdFindByte1 parser + promoted HttpCodec + RFC 7578 multipart + smuggling rejection
    Http2/                     #   Pure sans-IO RFC 9113 frames, bounded RFC 7541 HPACK, trailers, RFC 8441 (zero C callbacks)
    Http3/                     #   Pure sans-IO RFC 9114 frames + bounded RFC 9204 QPACK over Quic
    WebSocket/                 #   Rewritten Pure-NTU RFC 6455 client/server, binary BAREWire, RFC 8441, DO Hibernation, WrenHello
    WebTransport/              #   WebTransport over HTTP/3 Extended CONNECT -> Protocols/Moq & BAREWire bridge
    Grpc/                      #   Native gRPC/H2, gRPC-Web, ConnectRPC over Protocols/Protobuf (+ BAREWire-first matrix)
    Server/                    #   txArena coalescing, BitPacked SoA, per-request Arena, Ariel/DCont, /health & SIGTERM drain
    Client/                    #   Promoted Option A2 HttpTransport poll(2), MultipartBody streaming, HttpSendFn, PQ ALPN
  Profiles/                    # Stratum 7 (Six ClefPak-Sliceable Apache-2.0 Deployment Bundles):
    CloudflareContainer/       #   PRIMARY: Bidirectional linux/amd64 container <-> Workers, DO, R2, D1, KV, Queues, Calls
    Host_Server_IoUring/       #   Full Linux io_uring HTTP/1.1/2/3 + WS + gRPC + IPC server/client bundle
    Unikernel_Edge/            #   Firecracker virtio-vsock + virtio-net IP/UDP + PQ TLS + QUIC + minimal HTTP
    Host_Moq_Relay/            #   Multi-core io_uring + QUIC + MoQ + HTTP/3 + WebTransport relay
    Host_Ipc_Default/          #   Zero-network Local/{Pipes,Ring} + Framing (+ optional Protobuf)
    MCU_Serial_Radio/          #   Zero-network Bare-metal Link/{Serial,Radio} + COBS+CRC+BAREWire
```

---

## Primary Workload: `CloudflareContainer` Bidirectional Architecture (`TR-024`)

```mermaid
flowchart LR
    subgraph InboundEdge["Cloudflare Edge (Inbound)"]
        WIn["Workers &<br/>Durable Objects"]
    end

    subgraph Container["Clef linux/amd64 Container (Profiles/CloudflareContainer)"]
        direction TB
        Srv["Http/Server/<br/>io_uring + SIMD Http1 + txArena<br/>Http/WebSocket Binary BAREWire<br/>container.tcpPort, /health, SIGTERM"]
        App["Pure-Clef Service Logic<br/>Per-Request Arenas & Durable Receipts"]
        Cli["Http/Client + Http/WebSocket + Http/Grpc<br/>Promoted HttpTransport + HttpSendFn<br/>Net/Tls/Native (Strict PQ TLS 1.3) + Quic"]
        Srv --> App --> Cli
    end

    subgraph OutboundEdge["Cloudflare Resources (Outbound)"]
        direction TB
        WOut["Workers & Durable Objects<br/>(DO Hibernating WS BAREWire / ConnectRPC)"]
        Store["R2 (S3 SigV4 / Streaming Multipart)<br/>D1 (No-Retry /query) & KV"]
        Async["Queues, Calls &<br/>PLANTS MTC / FN-DSA Anchors"]
    end

    WIn -->|"HTTP/1.1, H2, WS BAREWire"| Srv
    Cli -->|"Strict PQ-Only TLS 1.3 ALPN<br/>X25519MLKEM768 + PQ/MTC Auth"| WOut
    Cli -->|"Unbuffered Streaming + SigV4"| Store
    Cli -->|"BAREWire .opcat REST / ConnectRPC"| Async

    classDef edge fill:#1e3624,stroke:#6b7,color:#dfd;
    classDef srv fill:#1a2a3a,stroke:#48a,color:#cdf;
    classDef app fill:#2e2440,stroke:#a7f,color:#edf;
    classDef cli fill:#1a3333,stroke:#4aa,color:#cff;

    class WIn,WOut,Store,Async edge;
    class Srv srv;
    class App app;
    class Cli cli;
```

---

## Cross-Repo Cherry-Pick Provenance (`TR-003`, `TR-006`)

| Source Repository & Proven Artifacts | Pure-NTU Clef Logic -> `Fidelity.Transport` | OS / C Farscape Bindings -> Outside `Fidelity.Transport` |
| --- | --- | --- |
| **`twelve-dollar-server-challenge/submissions/clef-ubuntu-braidpoint`** (`IoUring.clef`, `Http.clef`, `UtcClock.clef`, `Domain.clef`, `Main.clef`, `PosixHost.clef`) | Multi-ring `io_uring` reactor (`393,216` direct slots, `PBUF_RING`, `16 x 512 KiB` TX slabs) -> `Net/Sockets/`; SIMD `fdFindByte1` HTTP/1.1 -> `Http/Http1/`; `UtcClock` & `[<BitPacked>]` `RespSpan` -> `Http/Core/`; `txArena` coalescing & SoA server (`160,631 req/s` on 1 core at `--lto-O0`, `428/428` proved contracts) -> `Http/Server/` | `liburing-ffi` & `PosixHost` bindings -> `Fidelity.Platform/Environments/Linux/<Arch>/Bindings/{IoUring,PosixSys}` |
| **`Fidelity.Platform`** (`Protocols/{Http,WebSocket,Radio}`, `Environments/Linux/x86_64/Http/{HttpTransport,TlsTransport}.clef`) | `HttpTypes` & `GzipInflate` -> `Http/Core/`; `HttpCodec` -> `Http/Http1/`; `HttpTransport` Option A2 client -> `Http/Client/`; `TlsTransport` pure seam -> `Net/Tls/{Contracts,HostTls}/`; rewritten Pure-NTU `WebSocket` -> `Http/WebSocket/`; `Radio` wireless state machines -> `Link/Radio/` (`Virtio` & `Hardware/Silicon/Radio` remain in `Fidelity.Platform`) | Option A2 `PosixNet` & non-variadic `Libssl` bindings consolidated in `Fidelity.Platform/Environments/<OS>/<Arch>/Bindings/{PosixNet,Libssl}` |
| **`HelloFHE`** (`BareWireEnvelope.clef`, `PosixIpc.clef`) | Length-prefixed PQ-authenticated `BAREWire` framing (`ML-DSA-65`/`FN-DSA-512` + anti-replay ledger) -> `Framing/`; pure `AF_UNIX` flow -> `Local/Pipes/` | Duplicate POSIX IPC bindings retired into `Fidelity.Platform/Environments/<OS>/<Arch>/Bindings/PosixIpc` |
| **`ClefCloudCLI`** (`CliHostOs.clef`) | Checked partial-write `writeFdAll`, `EINTR`-safe loops, and `signalfd` (`SIGINT`/`SIGTERM`) drain -> `Contracts/`, `Local/Pipes/`, `Net/Sockets/` | Duplicate POSIX sys bindings retired into `Fidelity.Platform/Environments/<OS>/<Arch>/Bindings/PosixSys` |
| **`WrenHello`**, **`Fidelity.CloudEdge`**, **`Fidelity.CloudEdge.Actor`**, **`Conclave`** | Localhost binary `BAREWire` WebSocket bridge -> `Http/WebSocket/`; injected `HttpSendFn`, `.opcat`/SigV4/BLAKE3/retry contracts, DO Hibernating WebSockets (wire delivery vs. durable admission receipts), `FN-DSA` anchors -> `Http/{Client,WebSocket,Grpc}` & `Profiles/CloudflareContainer/` | Duplicate POSIX `pread`/socket bindings retired into `Fidelity.Platform/Environments/<OS>/<Arch>/Bindings/` |
| **`SafeSSL`** (`SafeSSL/src/Tls13/*`, owner-authorized Apache-2.0 reuse, **zero package dependency**) | Proven Pure-NTU TLS 1.3 handshake, record-layer, key-schedule, and RFC 9001 QUIC crypto-frame mechanics copied and adapted under the owner's 2026-12-27 license grant -> `Net/Tls/Native/` over `Fidelity.Cryptography` | Duplicate POSIX bindings in `SafeSSL` retired into `Fidelity.Platform`; zero `SafeSSL` software dependency in `Fidelity.Transport` |
| **External Third-Party C Libs** (`Fidelity.libftdi`, temporary Phase 1 C QUIC) | Pure-NTU serial & Phase 1 QUIC adapters -> `Link/Serial/`, `Quic/Contracts/` | Dedicated thin binding repos outside `Fidelity.Transport` (`Fidelity.libftdi`, disposable Phase 1 `Fidelity.ngtcp2`/`Fidelity.picoquic`) |

---

## Target Portfolio and Six ClefPak Profiles

| ClefPak Profile | Target Environment | Included Strata | `Conductor` / `Maestro` Verification |
| --- | --- | --- | --- |
| **`Profiles/CloudflareContainer`** (Primary) | Cloudflare Containers (`linux/amd64`) <-> Workers, DOs, R2, D1, KV, Queues, Calls | `Contracts`, `Framing`, `Net/{Sockets,Tls/{Contracts,Native}}`, `Quic`, `Protocols/Protobuf`, `Http/{Core,Http1,Http2,WebSocket,Grpc,Server,Client}` | Inbound `container.tcpPort` + `/health` + `SIGTERM` drain, outbound strict PQ-only TLS 1.3 & QUIC, classical-peer fail-closed checks, `.opcat`/R2/DO Hibernation |
| **`Profiles/Host_Server_IoUring`** | Linux x86-64 / ARM64 servers (`twelve-dollar-server-challenge`, S3, `Fanion`, `clefpak`, `Conclave`, `WrenHello`) | `Contracts`, `Framing`, `Local/{Pipes,Ring}`, `Net/{Sockets,Tls/{Contracts,Native}}` (opt. PQ `HostTls`), `Quic`, `Protocols/Protobuf`, `Http/{Core,Http1,Http2,Http3,WebSocket,Grpc,Server,Client}` | `160,631 req/s` 1-core (`--lto-O0`, `428/428` proved contracts) parity, `h2spec`, smuggling corpuses, PQ OpenSSL 3.5+/4.1+ differential oracles, `protoc` vectors |
| **`Profiles/Unikernel_Edge`** | Firecracker microVM (`RestrictedGuest64`, `virtio-vsock`, `virtio-net`) | `Contracts`, `Framing`, `Local/Vsock`, `Net/{UnikernelIp,Tls/{Contracts,Native}}`, `Quic`, opt. `Protocols/Protobuf` + `Http/{Core,Http1,WebSocket,Grpc,Server,Client}` | `Maestro` Firecracker runner + `Conductor` packet-loss/reorder campaigns; zero host POSIX/USB/`HostTls` symbols linked |
| **`Profiles/Host_Moq_Relay`** | Multi-core Linux `io_uring` live media and WebTransport relay | `Contracts`, `Framing`, `Net/{Sockets,Tls/{Contracts,Native}}`, `Quic`, `Protocols/Moq`, `Http/{Core,Http3,WebTransport,Server}` | `Olivier` + shared `Arena` + Boyland fractional-share (`CCS8470`/`CCS8471`) fan-out stress and tail-drop receipts |
| **`Profiles/Host_Ipc_Default`** | Local multi-process daemons (`HelloFHE`, `Atelier`, `Bozzetto`, `Conductor`, `maestrod`) | `Contracts`, `Framing`, `Local/{Pipes,Ring}`, opt. `Protocols/Protobuf` | PQ-authenticated `AF_UNIX` `BAREWire` throughput, `Split32Seqlock` stress, zero network/HTTP symbols linked |
| **`Profiles/MCU_Serial_Radio`** | Bare-metal MCU/FPGA (`HelloBlinky` `EK-RA6M5`, `HelloArty` `Arty A7-100T`, `Maestro` FT232H, BLE/Wi-Fi/LoRa nodes) | `Contracts`, `Framing`, `Link/{Serial,Radio}` | `Maestro` Mode 1 Renode, Mode 2 PIL (`Fidelity.libftdi`), Mode 3 HIL bit-flip/power-cut COBS+CRC resync; zero network/HTTP symbols linked |

---

## Delivery Progression (`M0` through `M7`)

```mermaid
flowchart TB
    subgraph P1["Foundation, Local IPC, Links & Network/PQ TLS"]
        direction LR
        M0["M0 (#245): Contracts,<br/>DAG/Zero-Farscape Guardrails,<br/>Framing & Provenance (#1..#4)"]
        M1["M1 (#246): Local IPC &<br/>Bare-Metal Serial / Radio<br/>Links (#5..#11)"]
        M2["M2 (#247): Hosted io_uring,<br/>Unikernel IP & Strict PQ<br/>TLS 1.3 (#12..#17)"]
        M0 --> M1
        M0 --> M2
    end

    subgraph P2["HTTP/1.1, Lean Runtimes, HTTP/2, gRPC & Cloudflare Cutover"]
        direction LR
        M3["M3 (#248): SIMD HTTP/1.1,<br/>Pure-NTU WebSockets &<br/>Lean Server/Client (#18..#24)"]
        M4["M4 (#249): Sans-IO HTTP/2,<br/>Protobuf, gRPC/Connect &<br/>CloudflareContainer (#25..#30)"]
        M2 --> M3 --> M4
    end

    subgraph P3["QUIC, HTTP/3, MoQ, ClefPak Profiles & Verification"]
        direction LR
        M5["M5 (#250): Sans-IO QUIC<br/>Phase 1 External -> Phase 2<br/>Native PQ QUIC (#31..#34)"]
        M6["M6 (#251): HTTP/3, QPACK,<br/>WebTransport & MoQ<br/>Relay Fan-Out (#35..#38)"]
        M7["M7 (#252): ClefPak Profiles,<br/>Platform Retirement, Proofs &<br/>Conductor/Maestro (#39..#42)"]
        M2 --> M5 --> M6
        M3 --> M6
        M1 --> M7
        M4 --> M7
        M6 --> M7
    end

    classDef p1 fill:#1a2a3a,stroke:#48a,color:#cdf;
    classDef p2 fill:#2e2440,stroke:#a7f,color:#edf;
    classDef p3 fill:#1e3624,stroke:#6b7,color:#dfd;
    class M0,M1,M2 p1;
    class M3,M4 p2;
    class M5,M6,M7 p3;
```

---

## Governing Documentation (Forgejo Wiki)

All architectural decisions (`TR-001` to `TR-026`), stratification matrices, protocol contracts, and delivery exit gates live on this repository's Forgejo wiki:

* [Home](https://forge.brdpt.dev/FidelityFramework/Fidelity.Transport/wiki/Home)
* [Architectural Decision Ledger](https://forge.brdpt.dev/FidelityFramework/Fidelity.Transport/wiki/Architectural-Decision-Ledger) (`TR-001` through `TR-026`)
* [System Architecture and Stratification](https://forge.brdpt.dev/FidelityFramework/Fidelity.Transport/wiki/System-Architecture-and-Stratification)
* [Local IPC Serial and Radio Links](https://forge.brdpt.dev/FidelityFramework/Fidelity.Transport/wiki/Local-IPC-Serial-and-Radio-Links)
* [Network Sockets Unikernel IP PQ TLS 1.3 and QUIC](https://forge.brdpt.dev/FidelityFramework/Fidelity.Transport/wiki/Network-Sockets-Unikernel-IP-PQ-TLS-1.3-and-QUIC)
* [Wire Protocols Protobuf and MoQ](https://forge.brdpt.dev/FidelityFramework/Fidelity.Transport/wiki/Wire-Protocols-Protobuf-and-MoQ)
* [HTTP Codecs WebSocket HTTP2 HTTP3 and WebTransport](https://forge.brdpt.dev/FidelityFramework/Fidelity.Transport/wiki/HTTP-Codecs-WebSocket-HTTP2-HTTP3-and-WebTransport)
* [Server Client Arena Execution and Cloudflare Containers](https://forge.brdpt.dev/FidelityFramework/Fidelity.Transport/wiki/Server-Client-Arena-Execution-and-Cloudflare-Containers)
* [Delivery Roadmap](https://forge.brdpt.dev/FidelityFramework/Fidelity.Transport/wiki/Delivery-Roadmap) (`M0` through `M7`, Issues `#1` through `#42`)

Work breakdown is tracked through [Milestones](https://forge.brdpt.dev/FidelityFramework/Fidelity.Transport/milestones) (`M0` to `M7`) and [Issues](https://forge.brdpt.dev/FidelityFramework/Fidelity.Transport/issues) (`#1` to `#42`).

---

## License

Apache-2.0 (`100% Pure-NTU Clef`, zero `SafeSSL` software dependency).
