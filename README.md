# Titus

A research agent you host yourself. People ask it questions in Discord, on a web page or from
VS Code; it answers with a local model, calls tools for the evidence, and **checks its own
answer against what those tools returned** before you read it. Anything that changes data or
runs code waits for a person to approve it, and code it writes runs in a sandbox with no
network.

Titus is an operator-configured system for one host, not a hosted service.

| | Status |
|---|---|
| **Security** | [![Semgrep](https://github.com/elatedmaniac/titus/actions/workflows/semgrep.yml/badge.svg?branch=main)](https://github.com/elatedmaniac/titus/actions/workflows/semgrep.yml) [![SAST](https://github.com/elatedmaniac/titus/actions/workflows/sast.yml/badge.svg?branch=main)](https://github.com/elatedmaniac/titus/actions/workflows/sast.yml) [![CodeQL](https://github.com/elatedmaniac/titus/actions/workflows/github-code-scanning/codeql/badge.svg?branch=main)](https://github.com/elatedmaniac/titus/actions/workflows/github-code-scanning/codeql) [![Secrets](https://github.com/elatedmaniac/titus/actions/workflows/secrets.yml/badge.svg?branch=main)](https://github.com/elatedmaniac/titus/actions/workflows/secrets.yml) [![Containers](https://github.com/elatedmaniac/titus/actions/workflows/containers.yml/badge.svg?branch=main)](https://github.com/elatedmaniac/titus/actions/workflows/containers.yml) [![Dependency review](https://github.com/elatedmaniac/titus/actions/workflows/dependency-review.yml/badge.svg?event=pull_request)](https://github.com/elatedmaniac/titus/actions/workflows/dependency-review.yml) [![Fuzz](https://github.com/elatedmaniac/titus/actions/workflows/fuzz.yml/badge.svg?branch=main)](https://github.com/elatedmaniac/titus/actions/workflows/fuzz.yml) |
| **Build, lint and test** | [![Rust](https://github.com/elatedmaniac/titus/actions/workflows/rust.yml/badge.svg?branch=main)](https://github.com/elatedmaniac/titus/actions/workflows/rust.yml) [![Go](https://github.com/elatedmaniac/titus/actions/workflows/go.yml/badge.svg?branch=main)](https://github.com/elatedmaniac/titus/actions/workflows/go.yml) [![pre-commit: ruff, mypy, clippy](https://img.shields.io/badge/pre--commit-ruff%20%7C%20mypy%20%7C%20clippy-4b6cb7)](docs/linting.md) |
| **Docs and site** | [![Wiki](https://github.com/elatedmaniac/titus/actions/workflows/wiki.yml/badge.svg?branch=main)](https://github.com/elatedmaniac/titus/actions/workflows/wiki.yml) [![Pages](https://github.com/elatedmaniac/titus/actions/workflows/pages.yml/badge.svg?branch=main)](https://github.com/elatedmaniac/titus/actions/workflows/pages.yml) |
| **Project** | [![sandbox: gVisor](https://img.shields.io/badge/sandbox-gVisor-5a5a5a)](docs/SYSTEM.md) [![license: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE) |

Each workflow badge is the live result of its last run on `main`; dependency review runs only
on pull requests, so its badge is the latest of those. The Rust and Go workflows run the
formatter, linter and tests of their image builds. The pre-commit badge is not a workflow: it
names the linters that run before a commit ([linting and static analysis](docs/linting.md)).

**[Documentation wiki](https://github.com/elatedmaniac/titus/wiki)** ·
[Docs index](docs/INDEX.md) · [System reference](docs/SYSTEM.md) · [Tests](TESTS.md)

## What it adds

| The usual problem with an agent | What Titus does about it | Read more |
|---|---|---|
| It states things its sources never said | Tools record facts; a rule engine gives every claim in the answer a verdict, shown as a footer | [Claim checking](docs/claim-checking.md) |
| It acts without asking | A policy decides who may call which tool; a gated call shows a card and waits for Approve or Decline | [Tool catalog and approvals](docs/tool-catalog.md) |
| Code it writes runs beside your data | Python runs in gVisor workers with no network, no credentials and fixed limits | [The control plane](docs/control-plane.md) |
| Your prompts go to someone else's model | Inference is llama.cpp on your own GPU, reached only through an authorizing gateway | [Inference identity](docs/inference-identity.md) |
| Long work dies with the chat | A ticket is an append-only record; a goal is a plan the agent works through over days | [Goals](docs/goals.md) |
| Numbers come from a web search | Declared public data sources come first, and each fetch leaves a receipt with its URL and hash | [Data sources](docs/data-sources.md) |
| Everyone shares one API key | Each person registers their own keys, sealed in the control plane | [Bring your own keys](docs/byok.md) |

## Architecture

```mermaid
flowchart LR
    subgraph people [People]
        D[Discord]
        W[Browser<br/>tickets, uploads, settings]
        V[VS Code and MCP clients]
    end
    subgraph edge [Edge]
        CF[Cloudflare Access<br/>Google sign-in, second factor]
        NG[nginx<br/>the only ingress]
    end
    subgraph core [Core]
        BOT[discord-bot · Python<br/>agent loop, tools, claim check]
        CP[control plane · Rust<br/>identity, policy, approvals,<br/>tickets, provisioning]
    end
    subgraph gpu [Local inference]
        LL[llama.cpp]
    end
    subgraph know [What the tools read]
        DOC[(Document library<br/>docling parses, Qdrant indexes)]
        REF[(Reference data<br/>Congress, offshore leaks, sanctions)]
        OUT[Public data APIs<br/>and the web]
    end
    subgraph box [Sandboxes · gVisor]
        PY[Python workers<br/>no network]
        RE[Binary analysis<br/>Ghidra, never runs the file]
    end
    subgraph owned [Owned by the control plane]
        TK[(Tickets<br/>PostgreSQL)]
        RES[(Per-person graphs,<br/>databases, collections)]
    end

    D <-->|Discord gateway| BOT
    W --> CF
    V --> CF
    CF -->|tunnel| NG --> BOT
    BOT -->|every grant and decision| CP
    CP -->|authorized completions| LL
    BOT -->|tool calls| know
    BOT --> RE
    CP -->|launches| PY
    CP --> TK
    CP --> RES
```

The bot runs the conversation; the control plane decides what it is allowed to do. The bot
holds no database password and no model key: it asks the control plane for a short-lived grant
naming the person and the task, and each service checks that grant again itself. Every
service, network, volume and limit is listed in the generated
[system reference](docs/SYSTEM.md).

## What happens to a question

```mermaid
sequenceDiagram
    autonumber
    actor P as Person
    participant B as Bot
    participant C as Control plane
    participant M as Local model
    participant T as Tools
    P->>B: a question
    B->>C: who is asking, at what tier, anything revoked?
    C-->>B: short-lived grant for this person and task
    loop until the answer is written
        B->>C: completion request
        C->>M: authorized, bounded, streamed
        M-->>B: text, or a tool call
        opt the call changes data or runs code
            B-->>P: approval card
            P->>B: Approve or Decline
        end
        B->>T: the call, after the policy check
        T-->>B: result, and the facts it recorded
    end
    B->>B: turn the answer into claims and check each one
    B-->>P: answer, verdict footer, sources
```

## How an answer is checked

The model writes the answer and translates it into claims. It never judges them: a verdict
comes from matching a claim against recorded facts and fixed rules, so it can be traced to the
tool call behind it.

```mermaid
flowchart LR
    T[Tool results] -->|structured data,<br/>never the tool's prose| F[Facts<br/>each tagged with its call]
    F --> E[Mangle rule engine<br/>derives what follows]
    A[Answer text] -->|one narrow model call| C[Typed claims]
    C --> V{Verdict per claim}
    E --> V
    V -->|supported| OK[Footer under the answer]
    V -->|contradicted or unsupported| R[Answer rewritten from the verdicts] --> A
```

Design and measurements: [claim checking](docs/claim-checking.md),
[why Mangle](docs/mangle-reasoner.md), [evaluation](docs/claims-eval.md).

## What stands between a request and an effect

```mermaid
flowchart LR
    R([A request]) --> A1
    subgraph who [Who is asking]
        direction TB
        A1[Cloudflare Access<br/>an invited identity?] --> A2[Roster and tier<br/>reader, operator or admin;<br/>banned or revoked?]
    end
    subgraph may [May they do this]
        direction TB
        A3[Cedar call policy<br/>this person, this tool, here?] --> A5[Approval card<br/>for a call that changes data<br/>or runs code]
    end
    subgraph again [Checked again where it happens]
        direction TB
        A6[Workload token and task grant<br/>short-lived, one audience] --> A7[The service that performs it<br/>checks grant and request itself]
    end
    A2 --> A3
    A5 --> A6
    A7 --> E([Effect, with an audit record])
```

A refusal at any step ends the request; a declined approval does too.

| Boundary | Mechanism | Read more |
|---|---|---|
| Internet to host | No published port for the agent: an outbound tunnel to Cloudflare, then nginx | [Encryption](docs/encryption.md) |
| Person to tool | Tiers, Cedar policies, approval cards | [Access and onboarding](docs/access-and-onboarding.md), [Cedar call policy](docs/cedar-call-policy.md) |
| Service to service | Short-lived workload tokens, TLS from a project CA on the hops that carry credentials | [Workload credentials](docs/workload-credentials.md) |
| Agent to model | The control plane authorizes each completion; the bot is not on the model's network | [Inference identity](docs/inference-identity.md) |
| Generated code to everything else | gVisor, no network, read-only root, dropped capabilities, verified limits | [The control plane](docs/control-plane.md) |
| Uploaded files | Hash-checked before parsing, analysed statically, never executed, never served back | [File vault](docs/file-vault.md), [malware hash gate](docs/virustotal-scanning.md), [binary analysis](docs/binary-analysis.md) |

## Long-running work

A ticket is the record of a piece of work. A goal is a ticket with a plan: the agent drafts
milestones with the owner, then works through them in unattended runs and reports each one. The plan can be revised
with the owner at any point while it is being drafted, and a run limit pauses a goal too.
Closing is always a person's decision.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Planning: /goal plan
    Planning --> Ready: Approve plan
    Ready --> Running: a run starts
    Running --> Ready: milestones remain
    Running --> Blocked: needs the owner
    Blocked --> Ready: owner answers
    Ready --> Paused: /goal pause
    Paused --> Ready: /goal start
    Running --> Finished: all milestones settled
    Finished --> [*]: a person closes it
```

More: [goals](docs/goals.md), [ticket workspace](docs/ticket-workspace.md),
[work items API](docs/work-items-api.md).

## What the agent can do

A small core of tools is always offered; the model loads a domain when a question needs it.
The full list, with the tier and approval each tool needs, is generated in the
[system reference](docs/SYSTEM.md#bot-tool-surface).

```mermaid
mindmap
  root((Titus tools))
    Core
      Web search and fetch
      Search the document library
      Tickets and goals
      Declared data sources
    Compute
      Python in the sandbox
      Profile, rank and model a dataset
      Trends and forecasts
    Knowledge
      Ingest documents, arXiv and feeds
      Public datasets
      Owned graphs, databases and collections
    Investigation
      Company ownership and filings
      Offshore leaks and sanctions
      Lobbying, campaign money and votes
      Markets and economic series
    Security
      Threat indicators
      Static reverse engineering
    Everyday
      Browser automation
      Places, routes and flights
      Videos
```

## Repository map

| Path | What it is | Language |
|---|---|---|
| `discord-bot/` | The agent loop, its tools, the claim check and the web and VS Code APIs | Python, Go (`reasoner/`) |
| `control-plane/` | Identity, policy, approvals, tickets, provisioning, inference gateway, sandbox supervisor (Compose service `data-broker`) | Rust |
| `docling/`, `qdrant/`, `rag-mcp/` | Document parsing, the vector store, and retrieval over MCP | Python |
| `ds-kernel/` | The image of a sandboxed Python worker | Python |
| `binary-analysis/`, `file-vault/` | Static reverse engineering, and uploads up to 15 GB | Python |
| `congress/`, `offshore-leaks/`, `research-graph/` | Local reference stores the tools query | Python, SQL, Cypher |
| `llama-cpp/` | The inference server image | - |
| `nginx/`, `settings-ui/` | The ingress, and the web front end it serves | nginx, TypeScript |
| `vscode-extension/` | Logs, traces and sessions from the editor | TypeScript |
| `tls-issuer/`, `monitoring/`, `security/` | The project CA, metrics and alerts, static-analysis rules | - |
| `scripts/`, `tests/cross/` | Operator and generator scripts, and host-side contract tests | Python, Bash |

## Running it

You need Linux, Docker with Compose, a GPU that llama.cpp supports, gVisor, and your own
Discord application and Cloudflare Access configuration. The full procedure is in
[setup and configuration](docs/setup.md).

```sh
docker compose --profile discord up --build -d   # most services sit behind this profile
bash scripts/test.sh status                      # each service's verdict
```

Each image carries its own tests and runs them when it starts; a service that fails them
refuses to serve, so a healthy container is one that passed.

```mermaid
flowchart LR
    B[build the image] --> T[scripts/test.sh boot<br/>the image's own suites] --> U[compose up] --> S[scripts/test.sh status]
    T -. a failure stops here .-> B
```

## Documentation

The same pages are on the [wiki](https://github.com/elatedmaniac/titus/wiki), which is
generated from this repository on every push to `main`.

| If you want to | Start with |
|---|---|
| Install and configure a host | [Setup and configuration](docs/setup.md) |
| Invite, ban or remove people | [Access, onboarding and offboarding](docs/access-and-onboarding.md) |
| Understand the control plane | [The control plane](docs/control-plane.md) |
| Drive the agent from code | [Agent API](docs/agent-api.md), [VS Code extension](vscode-extension/README.md) |
| Add a data source | [Data sources](docs/data-sources.md) |
| Know what is encrypted | [Encryption](docs/encryption.md) |
| Change the code | [Contributing](docs/contributing.md), [linting](docs/linting.md), [tests](TESTS.md) |
| See everything | [Docs index](docs/INDEX.md) |

## Tech stack

<details>
<summary>Languages, platform, services, models and tooling</summary>

**Languages**

![Python](https://img.shields.io/badge/python-%233670A0.svg?style=for-the-badge&logo=python&logoColor=ffdd54)
![Rust](https://img.shields.io/badge/rust-%23000000.svg?style=for-the-badge&logo=rust&logoColor=white)
![Go](https://img.shields.io/badge/go-%2300ADD8.svg?style=for-the-badge&logo=go&logoColor=white)
![TypeScript](https://img.shields.io/badge/typescript-%23007ACC.svg?style=for-the-badge&logo=typescript&logoColor=white)
![Bash](https://img.shields.io/badge/bash_script-%23121011.svg?style=for-the-badge&logo=gnu-bash&logoColor=white)

**Platform**

![Linux](https://img.shields.io/badge/Linux-%23FCC624.svg?style=for-the-badge&logo=linux&logoColor=black)
![Docker](https://img.shields.io/badge/docker-%230db7ed.svg?style=for-the-badge&logo=docker&logoColor=white)
![gVisor](https://img.shields.io/badge/gVisor-%235a5a5a.svg?style=for-the-badge)
![Nginx](https://img.shields.io/badge/nginx-%23009639.svg?style=for-the-badge&logo=nginx&logoColor=white)
![Cloudflare](https://img.shields.io/badge/Cloudflare-%23F38020.svg?style=for-the-badge&logo=Cloudflare&logoColor=white)
![Discord](https://img.shields.io/badge/Discord-%235865F2.svg?style=for-the-badge&logo=discord&logoColor=white)
![NVIDIA](https://img.shields.io/badge/nVIDIA-%2376B900.svg?style=for-the-badge&logo=nVIDIA&logoColor=white)
![GitHub Actions](https://img.shields.io/badge/github%20actions-%232671E5.svg?style=for-the-badge&logo=githubactions&logoColor=white)

**Services and data**

![FastAPI](https://img.shields.io/badge/fastapi-%23009688.svg?style=for-the-badge&logo=fastapi&logoColor=white)
![Pydantic](https://img.shields.io/badge/pydantic-%23E92063.svg?style=for-the-badge&logo=pydantic&logoColor=white)
![Postgres](https://img.shields.io/badge/postgres-%23316192.svg?style=for-the-badge&logo=postgresql&logoColor=white)
![Neo4j](https://img.shields.io/badge/Neo4j-%23008CC1.svg?style=for-the-badge&logo=neo4j&logoColor=white)
![SQLite](https://img.shields.io/badge/sqlite-%2307405e.svg?style=for-the-badge&logo=sqlite&logoColor=white)
![Qdrant](https://img.shields.io/badge/Qdrant-%23DC244C.svg?style=for-the-badge)
![Hugging Face](https://img.shields.io/badge/huggingface-%23FFD21E.svg?style=for-the-badge&logo=huggingface&logoColor=black)
![PyTorch](https://img.shields.io/badge/PyTorch-%23EE4C2C.svg?style=for-the-badge&logo=pytorch&logoColor=white)
![Node.js](https://img.shields.io/badge/node.js-%236DA55F.svg?style=for-the-badge&logo=node.js&logoColor=white)

**Models and agents**

![Qwen](https://img.shields.io/badge/Qwen-%236950EF.svg?style=for-the-badge&logo=qwen&logoColor=white)
![llama.cpp](https://img.shields.io/badge/llama.cpp-%231f2937.svg?style=for-the-badge)
![Strands Agents](https://img.shields.io/badge/Strands%20Agents-%230f766e.svg?style=for-the-badge)
![Model Context Protocol](https://img.shields.io/badge/MCP-%23111827.svg?style=for-the-badge&logo=modelcontextprotocol&logoColor=white)
![Docling](https://img.shields.io/badge/Docling-%23334155.svg?style=for-the-badge)
![ONNX](https://img.shields.io/badge/onnx-%23ffffff.svg?style=for-the-badge&logo=onnx&logoColor=black)
![Claude Code](https://img.shields.io/badge/Claude%20Code-%23D97757.svg?style=for-the-badge&logo=claudecode&logoColor=white)

**Policy, identity and reverse engineering**

![Cedar](https://img.shields.io/badge/Cedar%20policy-%237c3aed.svg?style=for-the-badge)
![Mangle](https://img.shields.io/badge/Mangle-%230369a1.svg?style=for-the-badge)
![Ghidra](https://img.shields.io/badge/Ghidra-%23b91c1c.svg?style=for-the-badge)
![JWT](https://img.shields.io/badge/json%20web%20tokens-%23000000.svg?style=for-the-badge&logo=jsonwebtokens&logoColor=white)
![Google](https://img.shields.io/badge/google-%234285F4.svg?style=for-the-badge&logo=google&logoColor=white)

**Analysis sandbox**

![Jupyter](https://img.shields.io/badge/jupyter-%23FA0F00.svg?style=for-the-badge&logo=jupyter&logoColor=white)
![pandas](https://img.shields.io/badge/pandas-%23150458.svg?style=for-the-badge&logo=pandas&logoColor=white)
![Polars](https://img.shields.io/badge/polars-%230075ff.svg?style=for-the-badge&logo=polars&logoColor=white)
![NumPy](https://img.shields.io/badge/numpy-%23013243.svg?style=for-the-badge&logo=numpy&logoColor=white)
![SciPy](https://img.shields.io/badge/SciPy-%230C55A5.svg?style=for-the-badge&logo=scipy&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-%23F7931E.svg?style=for-the-badge&logo=scikit-learn&logoColor=white)
![DuckDB](https://img.shields.io/badge/duckdb-%23FFF000.svg?style=for-the-badge&logo=duckdb&logoColor=black)
![Plotly](https://img.shields.io/badge/Plotly-%233F4F75.svg?style=for-the-badge&logo=plotly&logoColor=white)

**Observability and checks**

![Prometheus](https://img.shields.io/badge/Prometheus-%23E6522C.svg?style=for-the-badge&logo=Prometheus&logoColor=white)
![Grafana](https://img.shields.io/badge/grafana-%23F46800.svg?style=for-the-badge&logo=grafana&logoColor=white)
![Semgrep](https://img.shields.io/badge/Semgrep-%230a8f6b.svg?style=for-the-badge&logo=semgrep&logoColor=white)
![Vitest](https://img.shields.io/badge/Vitest-%23252529.svg?style=for-the-badge&logo=vitest&logoColor=FCC72B)
![esbuild](https://img.shields.io/badge/esbuild-%23FFCF00.svg?style=for-the-badge&logo=esbuild&logoColor=black)
![uv](https://img.shields.io/badge/uv-%23DE5FE9.svg?style=for-the-badge&logo=uv&logoColor=white)
![npm](https://img.shields.io/badge/NPM-%23CB3837.svg?style=for-the-badge&logo=npm&logoColor=white)
![Visual Studio Code](https://img.shields.io/badge/VS%20Code%20extension-%230078d7.svg?style=for-the-badge)

</details>

## License

Apache License 2.0; see [LICENSE](LICENSE). Two things in this repository are not covered by
it and keep their own terms: the Semgrep community rules that `scripts/semgrep-rules.py fetch` downloads into
`security/semgrep/community/` (Semgrep Rules License v1.0; not redistributed here), and the third-party data
sources the tools query.
