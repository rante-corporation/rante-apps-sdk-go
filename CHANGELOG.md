# Changelog

## 0.1.0 (unreleased)

- `Verifier`: checks Rante app access tokens as described in docs/tokens.md of rante-apps-sdk (signature from Rante
  Login's JWKS with key rotation and a refetch cooldown, `aud`, per-tenant `iss`, `exp` / `nbf` / `iat` with clock
  skew, `oid`, `idtyp`, no repeated claims), with optional tenant and scope requirements. Safe for concurrent use.
- `Principal`, `*Error` (with `Status()` and `WWWAuthenticate()`), `BearerToken`, `Middleware`,
  `PrincipalFromContext`, `WriteError`, `FrameAncestors`.
- `EventVerifier` (`NewEventVerifier`, `EventConfig`): checks the lifecycle events Rante sends to an app's event
  endpoint as described in docs/events.md of rante-apps-sdk (ES256 Security Event Tokens: `typ` `secevent+jwt`, no
  `jku` / `x5u` / `jwk` / `x5c` / `crit` / `zip`, keys from Rante's event JWKS cached 10 minutes with a 30-second
  refetch limit, exact `iss`, `aud`, `iat` within 5 minutes and 60 seconds of skew, one `urn:rante:app-events:` event,
  no repeated members), with RFC 8935 error codes (`*EventError` with `Err`, `Description` and `Body()`). Returns an
  `*Event`; `ChallengeResponse` answers the `app.events.verify` challenge and `WriteEventError` writes the 400.
  Signatures are checked with `crypto/ecdsa`. Safe for concurrent use.
- `Verifier` refuses a token with `typ` `secevent+jwt` (a lifecycle event) as `invalid_token`.
- Passes the shared conformance cases (conformance/tokens.json and conformance/events.json). On go-jose v4.
- Example external app on net/http, with a `/rante/events` endpoint.
