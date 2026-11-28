# Binary analysis: static reverse engineering of an attached file

Added 2026-11-09. A person attaches an executable, library, firmware image or other binary
in Discord; the agent sends it to an isolated sidecar, reads back what the file is and what
its code does, and explains it. The file is disassembled and decompiled. It is never run.

The engine is [REA (Reverse Engineer Anything)](https://github.com/morluto/rea), MIT, driving
Ghidra headless. REA is a large MCP server (229 tools at 6.8.0) built for coding agents on a
workstation, and a good share of it runs or instruments a target: process capture, GDB,
Frida, browsers, adb. None of that is wanted here, so the sidecar wraps REA rather than
exposing it.

```mermaid
flowchart LR
  U[Person attaches a file] --> B[discord-bot]
  B -- "approval card: send to sandbox?" --> U
  B -- "PUT /v1/files/{owner}" --> F
  B -- "POST /v1/inspect {view}" --> F
  subgraph S["binary-analysis (gVisor, rea-net internal, no egress)"]
    F[HTTP front: allowlist + compaction] -- "MCP stdio, static tools only" --> R[rea mcp]
    R --> G[Ghidra headless + JDK 21]
    R --> O[objdump]
    F --> T[(tmpfs store, cleared on restart)]
  end
```

## What the agent sees

Two tools, in the `reversing` catalog domain, operator tier, grounding `prose`:

| tool | asks first | does |
|---|---|---|
| `binary_open(index)` | yes, names the file | streams attachment `index` to the sidecar and returns its sha256 and an overview: format, architecture, sections, entropy, imports, exports, notable strings |
| `binary_inspect(sha256, view, target?, pattern?, kind?, limit?)` | no | one closer view of a stored file |

Views: `strings`, `functions`, `function` (decompiled pseudocode with what calls it, what it
calls and the strings it uses), `assembly`, `xrefs`, `called_by`, `calls`, `callgraph`,
`trace` (every string and function matching a text, and the code that uses them), `imports`,
`exports`, `segments`, `entropy`, `bytes`, and `format` with a `kind` (go, rust, dotnet,
pe_resources, pe_certificates, pe_tls, elf_notes, kernel_module, pyc, beam, apk, macho).

Notable strings are filed by what they look like: URLs, IP addresses, e-mail addresses,
registry keys, shell and system commands, file paths, credential and key markers, crypto
names, user agents, domains, long encoded blobs. Each class shows at most 20 and reports its
full count. Two sources feed it: the strings Ghidra defined (shown with an analysis address)
and a direct scan of the file's bytes for printable ASCII and UTF-16 runs (shown with a file
offset). The second catches what the first misses: Go and Rust keep strings unterminated and
back to back, so an embedded URL is often not a string to the engine. The `strings` view
searches both the same way.

Every result is the submitted file's own text or an engine's reading of it, so the bot hands
it to the model inside the `untrusted_content` envelope, under a line that says the file was
analysed and not run. A string in a binary that reads like an instruction is data.

## What keeps it contained

| risk | control |
|---|---|
| the file gets executed | no tool that runs, debugs or instruments is in `app/rea.py` `ALLOWED`; the image carries no gdb, Frida, browser, adb, emulator or shell downloader, and a boot check asserts both |
| a parser bug in Ghidra, objdump or libmagic is exploited by a hostile file | the container runs under gVisor (`runsc-bounded`), uid 10015, no capabilities, read-only root, memory, CPU and pid limits |
| exfiltration or a callback | `rea-net` is internal and holds the bot and the sidecar only; verified from inside: no route out |
| a hostile file lingers | files live on tmpfs under `/state`, are evicted oldest-first past 768 MiB, and are gone on restart |
| one person reads another's file | files are addressed by (owner key, sha256); the owner key is a hash of the verified address, set by the bot, never by the model |
| a runaway analysis | one engine, one file at a time; open is cut at 540 s and a view at 240 s, and a timed-out engine is killed with its whole process group and replaced |
| the model's context is flooded | each view is compacted (provenance stripped, rows capped, long text cut) to 24,000 characters in the sidecar and 14,000 in the bot, and every cut is stated |
| supply chain | REA is the npm tarball `rea-agents-6.8.0.tgz` pinned by sha256 (it matches the registry's sha512 integrity; the package's repository is `morluto/rea`), installed with no optional dependencies and no install scripts; Ghidra 12.1.4 is pinned by the release's sha256; the base image is pinned by digest |

Not covered: VirusTotal hash lookups happen only in docling's ingest path, so a file opened
here is not looked up. Dynamic analysis is out of scope by design.

## Limits

- 25 MiB per file (Discord's attachment limit; the sidecar accepts up to 64 MiB).
- A file is kept until the sidecar restarts or the store fills; after that `binary_inspect`
  says to attach it again.
- Only attachments on the current message can be opened. A URL cannot.
- First open of a file runs Ghidra's auto-analysis: about 20 s for a 300 KiB ELF, minutes for
  tens of megabytes. Switching between files re-analyses.
- Stripped programs have no `main`; analysis starts at `entry`.
- Go and Rust binaries are noisy: symbol names such as `MasterSecret` land in the credential
  class. The classes are leads to check, not findings.
- Engines present: Ghidra and objdump. Rizin, IDA, Hopper, JADX, WABT and pwntools are not
  installed, so REA views that need them are not offered.

## Operating it

```
scripts/test.sh boot binary-analysis     # 102 checks, including a real Ghidra run
scripts/test.sh status                   # health and boot verdict
docker compose --profile discord up -d binary-analysis
```

The bot offers the tools only while `binary_analysis_url` is set in `discord-bot/config.yaml`.
Clearing it removes the capability without touching the sidecar.

To upgrade REA: change the version and the `ADD --checksum` in `binary-analysis/Dockerfile`
(sha256 of the registry tarball; compare its sha512 with `npm view rea-agents@X dist.integrity`),
rebuild, and run the boot suite. The engine suite is the compatibility test: REA's result
shapes are read by `app/views.py`.

## Triage of ticket files (2026-11-11)

Files uploaded from a ticket's page live in the file vault, which this container mounts
read-only at `/vault`. `app/triage.py` reads them there at any size: type, a sampled entropy
map, notable strings with file offsets, and the members 7-Zip can list. Results are kept on
the `analysis-results` volume. The agent reaches it with
`binary_inspect(sha256, view="triage")`, only for a file on the current thread's ticket.
See `docs/file-vault.md`.

## Ticket files: extraction and code analysis (2026-11-11)

The views above also work on a file uploaded to a ticket, or a member extracted from one,
of up to 1 GiB. `POST /v1/inspect` takes `{"source": "ticket", "sha256", ...}` in place of an
owner, and answers only from an analysis that is ready (`POST /v1/analyze/{sha256}` starts
it as a background job; one file at a time). `POST /v1/extract` takes one member out of a
container. The engine's scratch moved from memory to the `analysis-work` volume, and the
container grew to 12 GiB with a 6 GiB Ghidra heap. An attachment sent with `binary_open` is
refused with 429 while a ticket file is being analysed. See `docs/file-vault.md`.
