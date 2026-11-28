# Data sources: declarative specs and adapter classes

Structured public databases come before web search for any number or series. A source is
a YAML file under `discord-bot/sources/`, validated at boot by `app/source_specs.py`; an
adapter class does the work for every source of its shape. Adding a source is adding a
file (and, if it needs a key, an environment variable), not writing a tool.

```mermaid
flowchart LR
    Y[sources/comtrade.yaml] --> S[SourceSpec<br/>validated at boot]
    S --> P[data_catalog.PROVIDERS<br/>enable/disable, audit]
    S --> H[data_sources.HOSTS<br/>pinned transport allowlist]
    S --> M[system prompt<br/>registered sources, best first]
    S --> D[source_describe tool]
    S --> F[source_fetch tool] --> Q[query_api class<br/>validate params, build URL,<br/>auth header, page, limits]
    Q --> T[data_sources.response<br/>HTTPS only, pinned addresses,<br/>no redirects off-host]
    F --> A[session asset + receipt<br/>URL, params, time, sha256, cite_as]
```

## Classes

| class | shape | status |
|---|---|---|
| `query_api` | HTTPS endpoint, parameters, token in a header or query, JSON or CSV back, optional paging | live (`app/query_api.py`) |
| bulk file | download a file from a listed host (Kaggle, Hugging Face, NASA, Natural Earth, Geofabrik) | existing code in `data_sources.py`, not yet spec-driven |
| warehouse | read-only SQL over a DSN with a schema allowlist and row/time caps | planned |

## The spec

`sources/comtrade.yaml` is the reference. The parts:

- `id`, `class`, `title`, `rank`, `subjects`, `coverage`, `cite_as`: what the model and the
  planner see. Rank orders sources that cover the same subject; the system prompt lists
  them best first.
- `base_url`, `keyed_base_url`, `hosts`: HTTPS only, and every URL must sit on a listed
  host. With a key configured the keyed endpoint is used.
- `auth`: `kind` (none, header, query, bearer), `name`, `secret` (an environment
  variable, read as `DISCORD_<secret>` or `<secret>`; never a value in the file),
  `optional` when the source answers without one.
- `limits`: rows, seconds and bytes per call. `approval`: `none` (default, bounded public
  data) or `always` (a card before each fetch).
- `operations`: each with a `path` (placeholders are parameters marked `in: path`),
  `params` (type, required, default, enum, pattern, description), `fixed` query values,
  `response` (format, dotted path to the records, dotted path to an error message,
  optional `page: {param, size, max}`), `columns` to keep and `units`.

Parameters are validated before any request: unknown names, missing required values,
enum and pattern mismatches are refused with the parameter's own description, so the
model corrects the call instead of guessing. Query tokens never appear in tool output.

## Tools

- `source_describe(source="")`: the registered list, or one source's operations and codes.
- `source_fetch(source, operation, params)`: one operation, rows staged as a CSV asset
  in the session sandbox with a receipt (`/data list` shows it), first rows and the
  asset path returned. When the sandbox refuses staging (no session membership) the rows
  are still returned and the reply says so.

Both are always offered (core surface). `source_fetch` runs unattended within the spec's
limits; a disabled provider (`/data sources`) refuses it.

## Adding a source

1. Write `sources/<id>.yaml`; the file name is the id. Run the boot suite: a bad spec
   fails at load with the field named.
2. If it needs a key, add `<SECRET>=` to `.env.example` and
   `DISCORD_<SECRET>: ${<SECRET>:-}` to the bot's environment in `docker-compose.yml`.
3. Nothing else: hosts, provider policy, prompt listing and tool descriptions follow the
   spec. Sources with multi-step auth or odd responses get a small subclass instead.

UN Comtrade is the first spec. Without a key it uses the public preview (500 rows per
call, rate limited: a 429 is reported as such). With `COMTRADE_API_KEY` set the keyed
endpoint and larger pulls apply.
