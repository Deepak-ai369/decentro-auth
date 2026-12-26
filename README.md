# decentro-auth

Hold a Decentro JWT properly.

Decentro's APIs take a short-lived JWT: you mint one with `client_credentials`, it lives 15 minutes, and every module call carries it. The failure this avoids is the boring one: ten workers each notice the token expired at the same second, all mint a new one, and the account takes a burst of auth calls it did not need. The second failure is quieter: a token that expires mid-request, a 401, and a job that dies for no reason.

```
python3 decentro_auth.py --selftest
python3 decentro_auth.py --client-id ... --client-secret ... --path /kyc/public_registry/validate
```

Standard library only. The self-test needs no Decentro account: it runs against a fake transport that speaks the request and response shapes in their docs.

## What it does

- One token per process, reused until 30 seconds before it expires.
- Single-flight refresh: when the token is stale, one thread mints and the rest wait for that result instead of minting their own.
- A 401 on any module call forces one fresh mint and one retry, then stops.

## What the self-test checks

```
all checks passed
```

- five calls inside the window mint one token
- a call at 14 minutes still uses that token
- a call past the margin mints exactly one more
- a 401 produces one fresh mint and one retry, and the retry succeeds
- ten threads hitting an expired token mint once between them

The last one is the point. A naive client mints ten tokens there, and the platform sees a spike from one account.

## Pointing it at Decentro

The token endpoint and payloads follow their docs: `grant_type: client_credentials` with `client_id` and `client_secret`, a response with `access_token` and `expires_in`. Credentials come from their team on the staging environment; nothing here guesses them.

```python
from decentro_auth import Auth

auth = Auth(client_id, client_secret, "https://staging.decentro.tech")
status, body = auth.call("/kyc/public_registry/validate", {"reference_id": "demo-1"})
```

## What it is not

- It does not wrap every module. `call()` takes a path and a body; the module payloads are the integrator's business.
- It is per process. Several processes need a shared cache, not this lock.
- The 30 second margin is a constant, not a measurement: if their clock and yours disagree by more than that, raise it.
