# Security policy

zword reads files that are, by the nature of reverse engineering, untrusted: malware samples, firmware images, archives from unknown sources. A bug in a parser is therefore a security bug. This page says what zword promises, what it does not, and how to report a problem.

## Reporting a vulnerability

Report privately. Do not open a public issue, pull request or discussion for a suspected vulnerability.

- Submit a [private report through GitHub](https://github.com/sai2fast/zword/security/advisories/new) once the public repository enables private vulnerability reporting.
- Include the output of `zword --version`, the host OS and architecture, the command or MCP tool call, and the impact you observed. Share the input only if you have permission. A minimized input or its SHA-256 and relevant, redacted `zword inspect` output can help confirm the report.
- Say whether the issue is already public.

The maintainer aims to acknowledge reports within seven calendar days and to provide an initial assessment or progress update within 30 calendar days. We will agree on a disclosure date with the reporter based on the issue and availability of a fix. We will credit reporters who wish to be named in the advisory. Fixes ship as a new version and are documented in the advisory and changelog.

Until 1.0, security fixes target the default development branch and the latest public release. If the latest public release is a preview, use the most recent preview.

## What parsing an untrusted file means here

Parsing and static analysis read file bytes and write results to the local store without launching the input as a host process. Explicit emulation interprets modeled instructions. Debugging drives a live process through a debug server: `zword debug` runs the command the user types, and the MCP server runs only complete commands its operator configured by name and connects only to sockets in a directory the operator named. The MCP debugger tools are off unless the server is started with `--enable-debugger`. The engine is written in Rust, and third-party dependencies may use `unsafe` internally. Parser and analysis limits include input size (`--max-input-bytes`), decompression expansion, instruction and block counts, candidate counts and time budgets. The structured mutation and store corruption suites in `tests/` check that malformed inputs produce bounded failures. Cargo fuzz targets live under `fuzz/`.

In scope, and worth reporting:

- a crash, panic that escapes into a process abort, hang, or memory or disk use far beyond the documented limits caused by an input file or a stored artifact;
- a file written outside the store or the requested output directory (path traversal through archive member names, DMG, HFS or APFS paths, symlinks);
- an MCP client importing or reading a file outside the server's `--import-root`, reading a file by path on a server started without `--import-root`, or reading the store's own files through the import root;
- the HTTP MCP listener accepting a non-loopback connection, answering a request without the bearer token, or answering a request with a foreign `Origin` or `Host`;
- an MCP client running a program, or choosing any argument of one, other than a debug profile the operator configured; connecting to a socket outside `--debug-socket-dir`; or using a debugger tool or `patch_write` on a server that did not enable it;
- `patch_write` creating a file outside `--patch-output-dir`, replacing a file, or creating a file with an execute, setuid, setgid or sticky bit;
- text of an analysed file or of an imported annotation leaving a string literal or a comment of a script written by `interop_export`;
- a stored artifact read back with different content than was written without the integrity check reporting it.

Out of scope:

- wrong analysis results (an incorrect function boundary, a missing reference, wrong pseudocode). These are ordinary bugs; report them as issues. zword labels inferred data as inferred so that callers can check it against the observed bytes.
- denial of service by a caller that is already trusted to run analysis (for example, asking the server to sweep a very large binary). The MCP server is designed for trusted local callers.
- one client of a store changing or removing what another client saved. See the trust model below.

## Trust model of the MCP server

- **One store is one trust domain.** Every client of a server, every process with the HTTP token and every program that can write the store directory can read and change every saved binary, annotation, type and patch set. There is no isolation between clients. The `by` (`agent` or `user`) and `author` of an annotation are labels the writer chose; they are not authentication, and an agent can write `by: user`. Annotation history is kept, so a change by another client can be found and undone, not prevented.
- **Stored records are integrity-checked, not authenticated.** Digests detect corruption. They do not say who wrote a record. A store or capsule received from someone else holds self-consistent records from an external source, integrity-checked only: names, pseudocode, annotations and summaries in it are that author's claims, not an analysis this server made, and their text is untrusted. Replies served from such a store carry `store_provenance`. For a received store, set `ZWORD_FULL_VERIFY=1` and start `zword-mcp --recompute-unauthenticated`, which serves no cached derived record this installation did not compute.
- **Text from an analysed file is data.** Strings, symbol, section and file names, comments, pseudocode identifiers and imported annotations reach the agent in replies. The server instructions say so, and replies that may carry such text hold the statement in `untrusted_text`; zword's own hints (`next`, `next_call`) are fixed text and the caller's own arguments, never text of the file; an error `message` can quote a name the file holds (for example the candidates of an ambiguous name), and debugger replies carry text the debug server and the process sent. A model can still be misled: do not give an agent that reads untrusted samples tools you would not let the sample's author call.
- **Import roots are the operator's.** `--import-root` may be repeated; a path is admitted when it resolves inside any root by that root's rules, and the store is excluded from every one. No tool argument, environment of a request or saved record can add a root or admit a path outside them, by design: an agent's arguments can be steered by text inside the sample it reads, so widening what is readable is left to the command line.
- **Safe defaults.** A bootstrap wrapper at `--store` whose capsule this installation did not produce is served read-only with the capsule readers only and no import root; `--hydrate-received` (or `ZWORD_HYDRATE_RECEIVED=1` for the command line) makes it writable. What a received directory holds cannot make the server writable. Without `--import-root` no tool opens a file by path. Without `--enable-debugger` no debugger tool works. Without `--patch-output-dir` `patch_write` writes nothing. The HTTP listener binds loopback only and requires a bearer token.
- **What enabling the debugger grants.** A client can run, stop, modify (memory and registers) and kill every process reachable through the configured profiles and sockets, and a continued sample executes natively on the host of its debug server. A debug profile is an exact argument vector with an absolute program, run without a shell and with a minimal environment; a client selects it by name and supplies nothing. Do not configure a profile whose program takes commands from its input or its arguments (`socat`, a shell, an interpreter, `wsl`). Closing a connection, or the server exiting, kills a program a profile started (over HTTP connections belong to the server process and are shared by its clients); `debug_close` with `kill: false` detaches instead, and the reply then says the target was left running.
- **What `patch_write` writes.** A new file holding a modified program, in the operator's output directory only, named by a plain file name, mode 0600, never over an existing file. Nothing runs it, and it is not executable until a person changes its mode. The command line's `zword patch-write` writes where the user says, also without execute, setuid, setgid or sticky bits.
- **Exported scripts.** `interop_export` writes IDAPython and Ghidra Java text that a person runs in their own tool. Saved names, comments, notes and imported structure names are written only as escaped string literals or encoded comment text. Read a script before running it all the same: it applies names and types to your database.

## Analysis worker processes

No set of parser limits can be shown to be complete, so the MCP server does not depend on them alone. `zword-mcp` runs every tool call that may open an input file or a stored snapshot in a separate worker process: the same executable, started in a hidden worker mode with a pool of up to `--workers` processes (default `--jobs`). One worker starts with the server; another starts only when a call would otherwise wait, and a worker beyond the first that stays idle for `--worker-idle-secs` (default 120) exits unless a call or background job still runs in it. The server process keeps the MCP transport, sessions, scheduling and the debugger connections; it runs only `debug_*`, `list_store` and `discover_tools` itself. The split is in `src/bin/zword_mcp/isolation.rs`; a tool it does not name runs in a worker.

Each worker carries one analysis call at a time and is limited by the operating system:

| | Windows | Linux | macOS |
| --- | --- | --- | --- |
| Memory | Job Object `JOB_OBJECT_LIMIT_PROCESS_MEMORY` (committed memory) | `RLIMIT_DATA` (private writable mappings, plus room for the reserved thread stacks); a cgroup v2 `memory.max` as well when the server's own cgroup delegates the memory controller (otherwise reported at startup) | A sampled soft bound, not a hard cap: the server samples each worker's physical footprint (`proc_pid_rusage`, `ri_phys_footprint`) every 25 ms while it runs a call and every 100 ms while idle, and kills a worker found above the limit (`out_of_memory`). A worker can exceed the limit by whatever it allocates between two samples before it is stopped. `RLIMIT_DATA` is also requested, but Darwin does not enforce it for most allocations |
| CPU time | `JOB_OBJECT_LIMIT_PROCESS_TIME` | `RLIMIT_CPU` | `RLIMIT_CPU` |
| Other | one active process (a worker cannot start programs), kill on job close, no fault dialogs | `RLIMIT_STACK`, no core dumps, killed when the server exits | `RLIMIT_STACK`, no core dumps |

The default memory limit gives the workers together at most half of physical memory, each between 1 GiB and 4 GiB (`--worker-memory-mb`); the CPU-time limit is 6 hours over a worker's life (`--worker-cpu-secs`). Analysis threads in a worker have 32 MiB stacks (`--worker-stack-mb`). The server stops a call that runs past its wall-clock deadline (`--worker-deadline-secs`, default read 300 s, analysis 900 s, long 3600 s) by killing its worker.

When a worker dies, the call it was running returns `status: failed`, `error: worker_exited` and a `reason`: `stack_overflow`, `out_of_memory`, `deadline`, `cpu_limit`, `malformed_reply`, `containment_unavailable` (macOS: the worker's memory could not be sampled, so it was stopped), `signal N` or `exit code N`, with the tool, the input's SHA-256 and the worker's exit. On Windows the reported `peak_memory_bytes` is the Job Object's peak; on macOS it is the highest sampled footprint, a lower bound on the true peak; on Linux it is not reported. Calls on other workers, and other clients, are not affected; the worker is replaced when the pool needs it. A call that kills workers twice (or a tool three times, or any tool five times on one input) within 10 minutes is refused at once with `quarantined: true` for the rest of that time.

Workers talk to the server over their stdin and stdout only: length-prefixed JSON messages, at most 1 MiB to a worker and 32 MiB from one, parsed strictly. A reply that is oversized, not valid, or not a tool result fails the worker like a crash. Workers write the store through the same code and atomic publication as before; the server verifies snapshots it reads itself and does not take a worker's word that something was published.

Not covered: the worker runs as the same user with the same file access as the server (it is not a sandbox), background jobs a call started stop with its worker (sweeps resume from the store), and `--in-process` turns the workers off for debugging.

## Recommended setup for untrusted samples

The limits above are defence in depth, not a sandbox. For samples you do not trust, especially malware:

- Run zword in a disposable virtual machine or container with no network access and no access to your home directory or credentials. A rootless container with a read-only bind mount for the samples and a writable volume for the store is enough for most work.
- Give the MCP server a dedicated `--import-root` that contains only the samples, and a dedicated `--store`. Clients can then import only from that directory.
- Give `--import-root` a directory that holds only the samples: never a home directory, a project checkout or a directory with credentials. Everything under it is readable and searchable by every client.
- Keep the HTTP listener on loopback (zword refuses other addresses) and do not expose it through a proxy. Every request needs the bearer token: zword prints a new one to standard error at start-up, or reads yours from `ZWORD_MCP_HTTP_TOKEN`. On Unix, `--http-token-file` accepts a regular file with no group or other access; Windows token files are refused until their ACLs can be verified. Everyone who has the token can use the whole server, so treat it like a password; requests from web pages (a foreign `Origin`) and under other host names are refused.
- Leave `--enable-debugger` and `--patch-output-dir` off for agents that read untrusted samples, unless the host is disposable.
- Run as an unprivileged user. zword needs no elevated rights.
- Treat extracted children (members materialized from archives, decoded IMG4 payloads, files copied out of APFS or HFS images) as just as untrusted as the original. They are written into the store or the output directory you choose, never executed.
- Remember that an agent connected to zword reads strings and pseudocode taken from the sample. Text inside a sample can be written to look like instructions to the agent; treat it as data.

<!-- BEGIN supply-chain-and-release section (branch agent/security-hardening).
     Other branches edit the sections above; keep this block whole when merging. -->

## Supported versions

| Version | Security fixes |
| --- | --- |
| Default development branch | Yes |
| Latest public release (or latest preview, before 1.0) | Yes |
| Any older release or preview | No: upgrade |

## Security contact

For this fork (`liru55/zword`), report vulnerabilities privately through GitHub's private vulnerability reporting: open the fork's [Security tab](https://github.com/liru55/zword/security) and choose "Report a vulnerability". Do not file a public issue for a security problem. Vulnerabilities in the upstream project itself are best reported to upstream (`sai2fast/zword`) as described under "Reporting a vulnerability" above.

> **Fork maintainer's note (2026-12-09):** the channel above takes effect once private vulnerability reporting is enabled in this fork's repository settings. Enabling it is the fork owner's final confirmation step; this text records the intended channel, it does not by itself switch the setting on.

## Threat model in plain words

- **Hostile files.** Every input file is assumed to be written by an attacker. Parsers and analyses must fail with a bounded error, not crash the process, run away with memory, disk or time, or write outside the store or the output directory you named. zword never runs an input as a host process.
- **A prompt-injected agent.** An MCP client is often an LLM agent that reads strings and pseudocode from the sample. Assume a sample can talk that agent into calling any tool the server offers, with any arguments. Server-side limits (the `--import-root` boundary, output-path checks, size and time budgets) are what protects you, not the agent's judgment. Give the server an import root that holds only samples, and review anything an agent writes (patched binaries, notes, exported scripts) before you run or open it in another tool.
- **A shared store is one trust domain.** Every client of one server, and everyone who can write the store directory or the import root, can change what the others read: annotations, notes, types and cached analysis. Records in the store are not authenticated per user. Do not share a store or an import root with people or processes you would not let edit your analysis. The import root must not be writable by untrusted local users (hard links inside it are followed).
- **Received stores and capsules are unauthenticated.** A SHA-256 in a store or capsule identifies the input binary; it does not prove that the analysis next to it was produced by zword from that binary. Open a store, capsule or export you received from someone else only if you trust that person as much as you trust your own store.

## The command-line tool is not confined

`--import-root` confines MCP clients only. The `zword` CLI opens any path you give it, as the user who runs it, and writes its store to `--output-dir`, which defaults to `.zword/objects` under the current working directory. That is intended for a local tool, but it means an agent that can run shell commands is not limited by the MCP server's import root at all: give such an agent only the access you would give it without zword.

These environment variables change behaviour in shipped binaries:

| Variable | Effect |
| --- | --- |
| `ZWORD_FULL_VERIFY=1` | Verifies stored snapshots in full instead of by sampling (stronger, slower). |
| `ZWORD_BENCH_AUTO_CAPSULE_STORE`, `ZWORD_BENCH_TWO_WORKER_CAPSULE`, `ZWORD_BENCH_UNNAMED_CAPSULE_STORE`, `ZWORD_BENCH_FLAT_CAPSULE_STORE`, `ZWORD_BENCH_PRESEAL_STORE_DIRECTORY` (and the other `ZWORD_BENCH_*` switches) | Switch the store to experimental capsule publication modes used for benchmarks. Not for normal use. In this fork they take effect only in binaries built with the non-default `bench-hooks` Cargo feature; a binary built without it ignores them entirely. |
| `ZWORD_WINDOWS_MCP_PATCH_WRITE_EXPERIMENTAL` | Enables the experimental Windows patch-write path for MCP clients. |
| `ZWORD_RESOURCE_LANG` | Picks the language folder whose `.mui` files are stored beside a PE imported from a path, and so the resource text that resource-loading calls are annotated with (semantic row 82). |

Done in this fork (2026-12-09): the `ZWORD_BENCH_*` switches are compiled in only with the non-default `bench-hooks` Cargo feature (all reads go through `zword::bench_env_var`), so release binaries cannot be put into these modes by the environment. Benchmark builds opt in with `--features bench-hooks`. Upstream still lists this as recommended but not done.

## Off by default, and why

- **HTTP listener** (`zword-mcp --listen`): stdio, used by one client, is the default. The HTTP listener binds loopback only and requires a bearer token on every request — from `ZWORD_MCP_HTTP_TOKEN`, from `--http-token-file` (Unix only), or generated from the OS random source and printed at start-up. The token is the only authentication there is: any local process or user that obtains it can drive the server, so treat it as a credential. (Fork fix, 2026-12-09: this bullet previously said "there is no authentication", which contradicted the trust model above, the README and the implementation; the text now matches the code.)
- **Debugger pipe transport** (`ZWORD_DEBUG_COMMANDS`): a listed program is started with arguments chosen by the MCP client, so listing one grants that client code execution as the server user.
- **`mimalloc` Cargo feature**: replaces the platform allocator with the mimalloc C library compiled from source, adding C code to every process that parses hostile input. Release builds do not enable it, and the release mitigation check fails an executable that contains it.
- **`ZWORD_BENCH_*` environment switches**: experimental store writers and measurement paths for benchmarks, not reviewed for normal use. In this fork they are inert unless the binary was built with the `bench-hooks` Cargo feature.

## What has and has not been reviewed

Internal code reviews of the parsers, the MCP surface, execution features, the store, and the first-party `unsafe` code and dependencies were done in December 2026 (static reading by the project's own reviewers). Malformed-input mutation tests, store corruption tests and cargo-fuzz targets run as part of development. **No independent third-party security audit has been done.** Do not read the measures here as a guarantee.

## Build and release hardening

- **`unsafe` code.** `Cargo.toml` denies `unsafe_code` for every target. The modules that call operating-system APIs the standard library does not cover opt out at module level, each with a one-line justification: `capsule`, `capsule::unnamed`, `isolation::os_limits` (Job Objects, `setrlimit`, `proc_pid_rusage`), `macos_path_trust`, `patch`, `patch::write`, `secret`, `source_index`, `store`, `store::import_paths`, `store::trust` and `windows_path_trust::windows_profile`. A few individual functions carry an item-level `#[allow(unsafe_code)]` for a single FFI call: `annotations` (macOS `geteuid`), `artifact` (two sites), `patch::write` (one further site), `sweep::export` (six sites) and the MCP server's security module (two sites). Test builds may use `unsafe` (the emulator compares results with instructions run on the host CPU; a test allocator counts allocations). Parsers, loaders, the emulator and the decompiler cannot gain `unsafe` without a visible change. CI runs clippy on Linux, Windows and macOS and fails on the denied lints. (Fork fix, 2026-12-09: this list previously named only five modules plus the worker limits module; it now matches the tree. The `allow`s themselves are unchanged.)
- **Dependencies.** All crates come from crates.io with checksums, pinned by the committed `Cargo.lock` and built with `--locked`. `cargo audit` (vulnerable, unmaintained, unsound and yanked crates) and `cargo deny` (`deny.toml`: advisories, banned crates, sources, licences) run in CI and gate every release build: no archive is built while either fails.
- **Workflows.** Every GitHub Action is pinned to a full commit SHA. Workflow tokens default to `contents: read`; only the attestation job (`id-token`, `attestations`) and the draft upload (`contents: write`) get more. Pull-request runs receive no secrets. The release build restores no cache.
- **Toolchain.** `rust-toolchain.toml` names the release compiler; CI checks that it matches the release workflow pin.
- **Executable mitigations**, checked on every release archive by `scripts/release_hardening.py`:

  | Target | Required | Reported only |
  | --- | --- | --- |
  | Windows (MSVC, x64 and arm64) | ASLR, high-entropy ASLR, DEP (linker defaults) | Control Flow Guard (not enabled yet) |
  | Linux (gnu, x64 and arm64) | PIE, full RELRO (`-z relro -z now`), non-executable stack, no text relocations, no writable and executable segment (rustc defaults) | |
  | macOS (arm64 and x86-64) | PIE, non-executable stack | Code signature, hardened runtime (releases are not signed yet) |

  All targets must use the system allocator.
- **Verifying a download.** Each release has a `SHA256SUMS` manifest and GitHub build provenance; `docs/install.md` shows the `gh attestation verify` command.

Not done yet, and recommended:

- Windows Control Flow Guard (`-C control-flow-guard` in the MSVC release flags, then `--require-cfg` in the release check) and CET shadow-stack compatibility (`-C link-arg=/CETCOMPAT`, x64 only). Neither has been build-tested with the release toolchain.
- Platform code signing: Authenticode for Windows (an OV or EV certificate, or Azure Trusted Signing), and Developer ID signing with notarization and the hardened runtime for macOS. Needs certificates held by the project owner.
- Bit-for-bit reproducible builds. Profile-guided optimization makes the output depend on profile data gathered on the build runner; the release archives are not reproducible today.

<!-- END supply-chain-and-release section -->
