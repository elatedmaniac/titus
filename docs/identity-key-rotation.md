# Identity task-signer rotation

<!-- kind: runbook -->

The control plane signs every identity assertion, task grant and dashboard grant
with an Ed25519 seed. Tokens carry the key id (`kid`, the first 16 hex digits of
the SHA-256 of the public key) in their header, and every verifier accepts either a
single raw public key or a JSON Web Key Set (JWKS) and selects the key by `kid`.
Rotation therefore needs no token-format change: it is a sequence of configuration
steps with an overlap window.

## Configuration

| Variable | Where | Meaning |
|---|---|---|
| `LINK_TOKEN_SIGNING_KEYS` | control plane (`data-broker`) | Comma- or whitespace-separated base64url seeds. The **first** seed signs; every seed is published. |
| `LINK_TOKEN_SIGNING_KEY` | control plane | Legacy single seed. Used only when `LINK_TOKEN_SIGNING_KEYS` is unset. |
| `AGENT_TOKEN_PUBLIC_KEY` | docling, ds-kernel, rag-provisioner, the control plane's own task verifiers | Either one raw base64url public key or a JWKS (`{"keys":[...]}`) with one entry per trusted key. |

`GET http://discord-link:8110/jwks` returns the JWKS the control plane currently
publishes (active key first). The `/internal/broker-authority` document carries the
same set under `grant_jwks`, so the capability broker follows rotation automatically.

## Procedure

Longest token lifetime: identity tokens live at most `LINK_TOKEN_TTL_SECONDS`
(900 s by default, 3600 s ceiling); task grants live at most 300 s.

1. **Generate** the next seed: `scripts/gen-token-key.sh`. Store the private half
   in `pass` next to the current one; keep the printed public half.
2. **Stage** it behind the current seed in the control plane:
   `LINK_TOKEN_SIGNING_KEYS="<current>,<next>"`, recreate `data-broker`. Nothing
   changes on the wire yet: the current key still signs.
3. **Publish** both public keys to every consumer by setting
   `AGENT_TOKEN_PUBLIC_KEY` to the JWKS from `GET /jwks` (or build it by hand from
   the two public halves) and recreating docling, ds-kernel and rag-provisioner.
   Verify each consumer's `/healthz` still reports the key configuration as usable.
4. **Promote** the next seed: `LINK_TOKEN_SIGNING_KEYS="<next>,<current>"`,
   recreate `data-broker`. New tokens now carry the new `kid`; tokens minted before
   the restart keep verifying because the old key is still published.
5. **Retire** after the longest token lifetime (one hour is safe):
   `LINK_TOKEN_SIGNING_KEYS="<next>"`, recreate `data-broker`; then remove the old
   entry from every consumer's JWKS and recreate them. Delete the old seed from `pass`.

Minting with `scripts/mint-service-token.sh` honours the same variables, so
operator-minted tokens always carry the active `kid`.

## Compromise

Skip the overlap: set `LINK_TOKEN_SIGNING_KEYS` to the new seed only, set every
consumer's `AGENT_TOKEN_PUBLIC_KEY` to the new key only, recreate everything, and
publish a revocation cutoff for affected subjects through the ordinary deauth path.
Any token signed by the compromised key fails verification at every consumer as soon
as it is recreated.

## Inference issuer keys

The inference OAuth issuer (`/oauth/inference/*`) rotates its own keys automatically:
a successor is pre-published ten minutes before activation, retired keys stay
verifiable for six minutes, and a store whose keys were all revoked bootstraps a fresh
key on the next request. Operator commands run inside the image:

```
docker compose exec -T data-broker control-plane identity-keys status
docker compose exec -T data-broker control-plane identity-keys revoke-key --kid <kid>
docker compose exec -T data-broker control-plane identity-keys recover-issuer
scripts/inference-enroll.py [--reenroll]   # workload (discord-bot) public keys
```
