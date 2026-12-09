# Prompt for the control-center agent

Implement the ResProxy integration against the **implemented v1 API**, replacing the
loopback HTTP + bearer token + adb forward proposal. The ResProxy implementation is
on branch `feature/tailnet-control-rpc` of `alexamiryan/res_proxy`; its full protocol
and provisioning instructions are in `docs/CONTROL-API.md`. These instructions supersede
the proposed transport and token fields in change I. Do not assume the APK is already
deployed or paired.

## Transport, pairing and storage

- RPC defaults off: turn on **Enable RPC** at the bottom of phone Settings after pairing, with Tailnet enabled.
  The switch is in the phone's settings and backups (pairings are not); turning it off closes connections and discards receipts.
- Backend connects directly to each phone's **embedded tailnet**, TCP **8443**.
  ADB remains for device automation/screens/recovery, not the ResProxy API.
- HTTPS with **TLS 1.3 and mutual TLS**. No bearer tokens. Pair the controller's
  exact public client certificate with each phone using the ResProxy
  `scripts/pair-control.py` tool over authorized ADB. A controller key can be scoped
  per phone or fleet segment; prefer per-phone keys for compromise isolation.
- Each phone generates its own self-signed server certificate. Obtain that public
  certificate over trusted ADB using `export-server`; store it against that phone.
  Trust only that exact device certificate. The TLS server name is the literal
  **`resproxy-control`**, regardless of the phone's tailnet IP/MagicDNS destination.
  Preserve certificate verification; never use rejectUnauthorized=false or TOFU.
- Example Node.js agent options (certificate contents supplied server-side):

  ```ts
  const agent = new https.Agent({
    ca: deviceServerPem,
    cert: controllerCertificatePem,
    key: controllerPrivateKeyPem,
    servername: 'resproxy-control',
    minVersion: 'TLSv1.3',
    rejectUnauthorized: true,
    keepAlive: true,
    maxSockets: 2,
  });
  // https.request({hostname: phoneTailnetAddress, port: 8443,
  //   path: '/v1/status', method: 'GET', agent, timeout: 10_000}, ...)
  // Destroy the request on timeout; limit response size and validate its schema.
  ```

- Store controller private keys encrypted at rest on the backend; never expose them
  in a page/log. The public per-phone server certificate is not a secret but its
  integrity is critical. Replace the proposed proxy_token_ref with references to
  device server trust and client credential material. Keep hardware/ADB identity
  separate from the RPC instance ID.
- Tailnet policy permits only the control host to farm-phone TCP 8443, plus ADB
  independently. The paired role is `read` or `control`; all calls require mTLS.
- No browser-to-device API calls, Origin header, cookies or query strings. Route
  portal actions through authenticated backend endpoints with existing CSRF checks.

## Wire contract

GET `/v1/status` returns:

```ts
interface ResProxyStatus {
  apiVersion: 1;
  instanceId: string; // changes on management listener/node restart
  timestamp: number; // Unix ms snapshot time
  desiredProxyOn: boolean;
  phase: 'DISCONNECTED' | 'CONNECTING' | 'CONNECTED' | 'ROTATING' |
         'PROXY_DOWN' | 'ERROR' | 'TAILNET_ONLY' | 'PAUSED';
  trafficBlocked: boolean;
  exitIp: string | null;
  verdict: 'UNKNOWN' | 'CLEAN' | 'SUSPICIOUS' | 'BAD';
  checking: boolean;
  provider: string;
  connectedAt: number; // Unix ms, zero if absent
  chainEnabled: boolean;
  vpnExit: string;
  location: {country: string; state: string; city: string};
  vpnProfiles: Array<{id: string}>; // no configuration or credentials
  mullvadExits: string[]; // cached choices; may be empty
  tailnetState: string;
}
```

Tolerate new fields, but fail closed on unsupported apiVersion/phase/verdict.
Record local receipt time too: do not rely solely on synchronized device clocks.
No raw last-error field or secrets are returned. Keep transport error separate from
proxy status; an unreachable API is not proof the proxy disconnected.

POST endpoints and exact bodies:

- `/v1/connect`: `{}`
- `/v1/disconnect`: `{}`; turns ResProxy off **including the tailnet and this API**: the phone is unreachable until
  someone turns it on locally. Treat it as one-way.
- `/v1/rotate`: `{}`; requires phase CONNECTED.
- `/v1/recheck`: `{}`; requires phase CONNECTED.
- `/v1/location`: `{"country":"us","state":"","city":""}`; replaces location;
  omitted fields become empty. Country empty or two lowercase letters. State/city
  provider codes `[a-z0-9_-]`, max 128 characters. State/city require country;
  city does not require state. Target availability depends on the provider.
- `/v1/vpn`: `{"exit":"wg:PROFILE_ID"}`, `{"exit":"mullvad:CODE"}` or `{"exit":""}`
  for chain off. Use IDs from vpnProfiles, not display names. Use mullvadExits for
  cached country/city/server choices; account must already be logged in on phone.

Every POST requires exact `Content-Type: application/json`, max body 2048 bytes,
and `Idempotency-Key: UUID` (16–80 ASCII letters/digits/hyphens). Unknown body fields
or non-string values are rejected. There is no backup import, settings replacement,
profile import, tailnet toggle, account login or shell endpoint.

202 returns `{id, command, body, state, createdAt, error?}`. Poll
GET `/v1/operations/ID` using the same client certificate. States:
`accepted`, `dispatching`, `dispatched`, `failed`.
**dispatched is a dispatch receipt, not completion of networking or reputation checks.**
After dispatch, poll status for the actual requested outcome. Do not treat a still-old
CONNECTED snapshot as proof rotate/location/VPN finished: require subsequent evidence
of the expected transition/outcome, and show ambiguous/time-out outcomes honestly.
A new residential session is not guaranteed to produce a different public IP.

Retry the same request with the same key. Same-client/key/command/body deduplicates;
a different payload or another client using that key gets 409. Receipts/deduplication
are in-memory for ten minutes; max 256 retained receipts, 16 queued commands. Queue
execution expires after 30 seconds. A listener restart loses receipts and changes
instanceId. Reconcile state after a restart; **never automatically replay an ambiguous
rotate**. If a command timed out while dispatching, its outcome may be unknown.
A portal timeout does not cancel ResProxy's ongoing retries.

Fixed operation errors: vpn_permission_required, account_required, not_connected,
invalid_location, no_proxy, unsupported_chain, unknown_vpn, mullvad_login_required, vpn_catalog_unavailable,
dispatch_failed, expired, revoked. VPN approval/account setup must be done locally.
Mullvad choices may need loading in ResProxy Settings -> VPN before remote use.

HTTP: 400 invalid request, 403 unpaired/revoked/read-only, 404 unknown route/receipt,
409 idempotency conflict, 413 oversized body, 415 incorrect content type,
429 queue/receipt capacity, 503 missing/stale (>10 s) Android snapshot. Unauthorized
clients normally fail the TLS handshake before HTTP. Do not blindly retry failures.

## Portal behavior and leases

- Poll healthy devices at a modest interval (e.g. 5 seconds), with bounded concurrency,
  jitter/backoff for unavailable devices and one alert per outage. Use faster bounded
  polling while waiting for commands. Reuse TLS connections.
- Only allow bot work with fresh phase CONNECTED, trafficBlocked=false, and an explicitly
  allowed verdict. UNKNOWN is not CLEAN. Implement the owner's SUSPICIOUS policy explicitly.
  Unreachable/stale/unknown status blocks new bot actions.
- Serialize **all** proxy mutations under the existing device action queue or exclusive
  admin lease. Do not rotate/change location/chain/disconnect during a bot reply.
  ResProxy does not implement the portal's lease database or fencing protocol.
- Display desiredProxyOn independently from actual phase and trafficBlocked.
  TAILNET_ONLY is a reachable managed phone with its residential proxy off.
- Disable unsupported controls instead of falling back to UI automation or broadcasts.
- Preserve existing screen privacy, session/Host/Origin checks and no-recording policy.

Add fake HTTPS-client tests for status validation/staleness, every command, mTLS/trust
failures, read-only refusal, 409, 429/503, dispatch-versus-completion, lost receipts,
instance changes, ambiguous rotate, and queue/lease exclusivity. Update the architecture
proposal and data model to match the implemented protocol. Device acceptance must
include disconnect (API unreachable afterwards), rotation/proxy outage, network
switch and screen-off; host tests alone do not prove Android background reliability.
