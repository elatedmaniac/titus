# Keys API (`/api/keys`)

The contract between the extension's *Set an API key…* / *Remove an API key…* commands
(`src/api.ts`, `src/types.ts`) and the bot's `app/keys_api.py` (docs/byok.md). Admission is
the session API's (any signed-in person, for their own keys), JSON in and out, errors
`{"error": "<message>"}`. The API admits `GET`, `POST` and `DELETE` only.

| Route | Body | 200 | Errors |
|---|---|---|---|
| `GET /api/keys` | – | `{"keys": [{"name", "created_ns", "verified_ns", "status": "stored"\|"verified"\|"invalid"}], "providers": [{"name", "label", "where", "metered", "operator_fallback"}]}` | 503 store unavailable |
| `POST /api/keys` | `{"name", "value"}` | `{"name", "verified": bool, "probe": "ok"\|"refused"\|"unreachable"\|"budget"}` (`budget`: stored unverified, checked later) | 400 shape, 403 not a linked person, 422 provider refused the key, 503 |
| `DELETE /api/keys/{name}` | – (`*` removes all) | `{"removed": n}` | 400 shape, 503 |

`name` is a provider id (`serpapi`, `quiverquant`, `tavily`, `fred`, `congress`, `fec`, `lda`)
or `source:<id>` for a YAML source. The value is sent once and never returned by any route.
