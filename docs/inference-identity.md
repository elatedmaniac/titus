# Inference identity and key rotation

<!-- kind: runbook -->

How the bot is allowed to reach the model, which keys that takes, how they rotate, and what to
run to enroll, revoke or recover them.

## How a completion is authorized

The agent calls the Rust broker's OpenAI-compatible `/v1` routes using short-lived
inference access tokens. The identity service authenticates signed workload
assertions and checks current user bindings, roster membership and revocations.
The broker authorizes the exact model/operation before contacting llama.cpp and
rechecks active streams every 30 seconds. It limits concurrency, input/output size,
generation tokens and request duration. Disconnecting cancels the upstream request.

The agent's private workload keys live on `inference-identity`; the inference
issuer keys and registered public workload keys live under `link-data/inference`.
These are separate from the task-grant signer. Workload keys rotate every
seven days, issuer keys every 30 days, with ten-minute prepublication and bounded
old-key overlap. Acknowledged registration gates workload key activation; the
key-set proof is the SHA-256 of the sorted-key compact JSON of the submitted
keys. If every issuer key is revoked or retired, the native issuer bootstraps a
fresh key on its next reconcile instead of refusing service. The agent renews in
the background even when idle; failures deny inference without falling back to
its former shared API key.

## Enrollment

Initial enrollment is an operator action after the new images and volumes start:

```sh
python scripts/inference-enroll.py
docker compose exec -T data-broker control-plane identity-keys status
```

The broker alone mounts `.secrets/inference/backend-key`, matching llama.cpp's
backend key. The agent does not join `llm-net` or receive that key. Prometheus
still uses `VLLM_API_KEY` for metrics, so that pass entry must remain. Internal
transport relies on this single host's private Docker networks. Qdrant, the two
PostgreSQL stores, the two Neo4j graphs of the compose file, llama.cpp and every
listener of the control plane serve TLS from the project CA; the other hops are not yet
encrypted ([docs/encryption.md](encryption.md) lists them) and must not be
extended across untrusted hosts without TLS. No OAuth endpoints are exposed by the public nginx routes.

## Revocation and recovery

For emergency workload revocation, run
`docker compose exec -T data-broker control-plane identity-keys disable`. Existing
access tokens are denied on the next authorization check. Trusted recovery uses
`python scripts/inference-enroll.py --reenroll`; this disables the old identity,
generates fresh workload keys in place, and registers their public halves. Issuer
key revocation uses `identity-keys revoke-key --kid ID`, and
`identity-keys recover-issuer` explicitly invalidates all old issuer keys and
generates a new one. Keep backups private; never restore revoked key state into
active service.
