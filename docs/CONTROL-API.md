# Embedded-tailnet control API v1 (Android)

Implemented on `feature/tailnet-control-rpc`, based on embedded-tailnet commit `084ec2f`.
No exported Android component, Wi-Fi/loopback listener, ADB forward, bearer token,
public Internet endpoint or backup-import endpoint is provided.

## Pairing and trust

The API is opt-in, per Android user/install. It requires an enabled embedded tailnet and **Settings → Remote control → Enable RPC**.
RPC defaults off. The switch is the setting `tailnet.controlRpc`: it travels in exported backups (pairings and the
server identity don't), a config push never changes it on the receiver, and tailnet logout turns it off.
Turning RPC off closes existing management connections and discards queued commands/receipts.
Turning it back on creates a new instanceId; neither action restarts the tailnet or VPN.
An authorized ADB administrator provisions public client certificate fingerprints.
The controller's private key must never be installed on the phone.

1. On the control server, generate a dedicated self-signed client certificate/key:

   ```sh
   umask 077
   openssl req -x509 -newkey ed25519 -nodes -days 365 \
     -keyout controller.key -out controller.pem -subj /CN=farm-controller \
     -addext extendedKeyUsage=clientAuth
   ```

2. On a trusted ADB host, with a copy of the **public** `controller.pem`:

   ```sh
   python3 scripts/pair-control.py --serial SERIAL pair controller.pem --role control
   ```

   Default role is `read`; explicitly request `control` for mutations. The script targets
   only the foreground Android user and requires the debug build's `run-as` capability.
   It atomically updates `files/tailnet/control-clients.json`. Format:

   ```json
   {"clients":[{"sha256":"lowercase SHA-256 of exact client certificate DER","role":"control"}]}
   ```

   If a fingerprint appears more than once, the first entry decides (TLS, every request and queued dispatch use the
   same rule); an entry with a role other than `read` / `control` pairs nothing. The script refuses to write when it
   can't read the existing policy (only a missing file counts as "no policy"), so a failed read never replaces the
   other pairings.

3. Turn on **Enable RPC** at the bottom of ResProxy Settings, with Tailnet enabled.
   Pairing alone never enables RPC. A valid policy plus the enabled switch creates the
   listener without restarting the node. No policy means no listener.
   While RPC is on, port 8443 never falls back to generic inbound forwarding (even if the listener couldn't start);
   with RPC off, 8443 is an ordinary inbound port.

4. Retrieve the device's public server certificate over the trusted ADB channel:

   ```sh
   python3 scripts/pair-control.py --serial SERIAL export-server phone-server.pem
   ```

   Deliver this certificate to the control server through a trusted channel. Trust
   this exact per-device self-signed certificate. TLS SNI and hostname verification
   must use **`resproxy-control`**; the transport destination is the phone's tailnet IP
   or MagicDNS name. Never disable certificate verification, use TOFU over the network,
   or trust one device certificate for another phone.

5. Restrict tailnet policy to the control host -> farm phones TCP 8443 (and independently
   5555 for ADB). A listener on tsnet's virtual address is not a Wi-Fi device listener.
   Do not enable Funnel or port forwarding.

   ```sh
   curl --noproxy '*' --cacert phone-server.pem \
     --cert controller.pem --key controller.key \
     --connect-to resproxy-control:8443:PHONE_TAILNET_IP:8443 \
     https://resproxy-control:8443/v1/status
   ```

TLS 1.3 and an exact pinned client certificate are mandatory. The server verifies client
proof of private-key possession, certificate validity and pairing. No CA-wide client
trust is granted. Client role/pin is rechecked on every HTTP request (including reused
connections) and before queued dispatch. Removing a pin or downgrading to `read` blocks
queued controls. Policy cannot be changed through this API.

Use `unpair FINGERPRINT` with the pairing script to revoke a client immediately.
For certificate rotation, pair the new public certificate, switch the server's client
credentials, then unpair the old fingerprint. Track expiry and rotate before expiration.
The device server certificate lasts ten years; its private key is encrypted with AES-GCM
under the existing Keystore-backed tailnet state key, in `files/tailnet/control/state.enc`.
It survives ordinary restarts and client rotation. App data clearing, tailnet logout or
identity deletion requires re-pairing and trusted re-export. No RPC identity or policy
is included in ResProxy's exported backups. Debug/ADB administrators can read or modify
app state and are outside this API's security boundary.

## Requests

All endpoints require mTLS. API calls are backend-to-device, never browser-to-device.
No cookies, Origin header, query parameters, redirects or browser CORS support.
Responses are JSON and `Cache-Control: no-store`. Do not log private keys or TLS material.

| Method/path | Body | Meaning |
|---|---|---|
| GET `/v1/status` | none | Allowlisted current snapshot, also includes VPN IDs/catalog |
| POST `/v1/connect` | `{}` | Turn proxy on using saved account/settings |
| POST `/v1/disconnect` | `{}` | Turn ResProxy off. The tailnet node runs only inside ResProxy, so this ends management too: the phone is unreachable until turned on locally |
| POST `/v1/rotate` | `{}` | New proxy session/IP; requires CONNECTED |
| POST `/v1/recheck` | `{}` | Reputation recheck; requires CONNECTED |
| POST `/v1/location` | `{"country":"us","state":"","city":""}` | Replace target location; omitted fields become empty |
| POST `/v1/vpn` | `{"exit":"wg:PROFILE_ID"}` | Select existing VPN; also `mullvad:CODE`, or empty string for no chain |
| GET `/v1/operations/ID` | none | Dispatch receipt belonging to this client certificate |
| GET `/v1/locations` | none | The active provider's location catalog: countries only (`code`, `name`), with `provider`, `source` (`BUILT_IN`, `CACHED`, `LIVE`, `NONE`) and `fetchedAt` |
| GET `/v1/locations/CC` | none | One country of that catalog (`CC` = its two-letter code) with its `states` (each with `cities`) and `cities`; 404 `unknown_country` |

POST requires exact `Content-Type: application/json` and an `Idempotency-Key` header:
16–80 ASCII letters/digits/hyphens (UUID recommended). Bodies have a 2048-byte limit;
unknown keys and non-string values are rejected. State/city are lowercase provider
codes `[a-z0-9_-]` (max 128); country is empty or two lowercase letters. State/city require
a country; a state is not required for a city. Location targeting availability is still
provider-dependent. VPN imported IDs must exist. Mullvad account must already be logged
in; codes must occur in the app's cached relay catalog. Open Settings -> VPN to load that
catalog if unavailable. API cannot import profiles, log in to Mullvad, change accounts,
change tailnet settings, disable protection, import backups, or execute shell commands.

### Status schema

```json
{
  "apiVersion": 1,
  "instanceId": "opaque random ID for this bridge lifetime",
  "timestamp": 1796200000000,
  "desiredProxyOn": true,
  "phase": "CONNECTED",
  "trafficBlocked": false,
  "exitIp": "203.0.113.1",
  "verdict": "CLEAN",
  "checking": false,
  "provider": "IPROYAL",
  "connectedAt": 1796200000000,
  "chainEnabled": false,
  "vpnExit": "",
  "location": {"country":"us","state":"","city":""},
  "vpnProfiles": [{"id":"existing-profile-id"}],
  "mullvadExits": ["mullvad:se", "mullvad:se-got", "mullvad:se-got-wg-001"],
  "tailnetState": "Running"
}
```

Phases: DISCONNECTED, CONNECTING, CONNECTED, ROTATING, PROXY_DOWN, ERROR, TAILNET_ONLY, PAUSED (Home → Pause:
proxy off for a while, traffic direct). TAILNET_ONLY is no longer produced by current builds.
Verdicts: UNKNOWN, CLEAN, SUSPICIOUS, BAD. `exitIp` may be null. Catalogs may be empty.
`timestamp`/`connectedAt` are Unix milliseconds; zero connectedAt means no active start
(in TAILNET_ONLY it is the start of the tailnet-only mode). A rotate keeps connectedAt.
Diagnostics audit each dispatched command with the public client-certificate fingerprint,
request ID and fixed outcome, never the request body.

No raw error messages, keys, profile configuration, account usernames/passwords, auth URLs
or tailnet peer list are returned. Clients must tolerate additional fields.

Gate bot work on a fresh status with phase CONNECTED, trafficBlocked false and an
explicitly acceptable verdict. UNKNOWN is not CLEAN. Decide whether SUSPICIOUS is
acceptable in the portal policy. Lost/stale status means unavailable: stop new actions.

### Asynchronous controls

POST returns 202 with a receipt:

```json
{"id":"request-UUID-1234567890","command":"rotate","body":{},"state":"accepted","createdAt":1796200000000}
```

Poll GET `/v1/operations/ID` until `dispatched` or `failed`. Intermediate states are
`accepted` and `dispatching`. **Dispatched means delivered to the existing Android
controller/settings repository, not that a new checked IP is ready.** Then poll status
for the desired outcome. `connect`/`disconnect` are desired-state operations; repeated
calls are harmless. Rotate is not intrinsically idempotent; reuse the same key on retry.
A duplicate same-client/key/command/body returns the same receipt; a different payload
or client using that key gets 409. Location uses the same session-restoration/live-apply
path as the UI. VPN settings use the existing upstream-rebuild watcher.

Receipts and deduplication are in-memory for **10 minutes**, at most 64 retained
receipts per client certificate (1024 in all) and 16 queued controls. Queue dispatch expires after 30 seconds. A bridge/node
restart loses receipts; use instanceId/status to reconcile, and do not automatically
replay ambiguous rotate commands. No exactly-once guarantee spans crashes. A dispatching
receipt can remain uncertain after an interruption. The control center must serialize
mutations under its device lease and wait for completion before the next mutation.
A 60-second portal timeout does not cancel ResProxy's ongoing connection retries.

Fixed dispatch errors include vpn_permission_required, account_required, not_connected,
invalid_location, no_proxy (location on a chain without a proxy hop), unsupported_chain (a VPN after a tailnet exit
node), unknown_vpn, mullvad_login_required, vpn_catalog_unavailable,
dispatch_failed, expired, revoked. VPN system approval cannot be granted through RPC.

HTTP errors: 400 invalid request/body/key, 401 missing authentication (normally fails
at TLS first), 403 unpaired/revoked/read-only, 404 unknown endpoint/receipt, 409 key
conflict, 413 body too large, 415 wrong content type, 429 bounded queue/receipt storage
full, 503 no Android status published within ten seconds. There is no remote cancellation.

## Lifecycle and validation

Management runs independently of proxy repair/rotation while the embedded node is enabled
and the VPN service exists; Disconnect stops both (ResProxy off = everything off). Disabling/logging out of the tailnet, killing
or force-stopping the app, connectivity loss, or Android suspension makes it unreachable.
Recovery relies on existing service watchdogs or separate ADB access; no always-reachable
guarantee is possible for a stopped process. Each Android user has separate identity/state.

Automated tests cover mTLS missing/unpaired clients, pinned server verification, roles,
revocation, bounded body validation, duplicate controls, queue expiration, reserved-port
fallback refusal, and a real tsnet peer-to-peer HTTPS status request using testcontrol.
Device acceptance still requires testing Wi-Fi changes, screen-off and proxy-down behavior
on a paired phone. Do not assume the app's background behavior has been verified just
because host integration tests pass.

### Observed on a phone (Samsung SM-A085F, 0.1.34, 2026-12-02)

A controller on a farm host ran status, connect, rotate, recheck, location, vpn and
disconnect over the tailnet (DERP-relayed, about 0.25 s per status request). What a
client polling `/v1/status` about once a second sees:

- **Pairing before the app starts.** A policy written while the app is stopped or being
  updated starts the listener at the next node start, provided Enable RPC is on (0.1.34
  predates that switch); no restart from Settings is needed.
  A pin added or removed while the listener runs counts at the next request.
- **Refusal.** An unpaired or revoked client certificate gets the TLS alert
  `bad_certificate` (42) just after the client's handshake completes (TLS 1.3). Node
  reports it as `ERR_SSL_SSL/TLS_ALERT_BAD_CERTIFICATE`. A revoked pin on a kept
  connection gets HTTP 403 until that connection closes.
- **connect.** CONNECTED within about 0.1 s, with `exitIp` null, `checking` true and
  `trafficBlocked` true until the exit IP check ends (about 6-8 s).
- **rotate and location.** `ROTATING` lasts about 15 ms, too short for a poller to see,
  and `connectedAt` stays the same. The visible change is `exitIp` going to null with
  `checking` true, then the new IP. A location that restores an earlier session can give
  the earlier exit IP again. Watch for `exitIp` cleared or changed, then `checking` false.
- **TAILNET_ONLY.** `connectedAt` is the time the tailnet-only mode started, not zero.
- **location.** Any two lowercase letters are accepted as a country (`zz` dispatched);
  the provider decides later whether it can target it. Validate countries in the client
  (against `GET /v1/locations`, see below).
- **pair-control.py.** `adb exec-out` exits 0 whatever the device command does, mixes
  stderr into stdout and never closes stdin. The script therefore sends the policy as
  base64 in the command line, checks end markers and reads the policy back. Removing the
  last client deletes the policy file (an empty client list is an invalid policy).

### Location catalog

The app publishes the catalog of the active provider (the same list its location pickers show: IPRoyal's
`resi-api /v1/access/countries` or Geonode's targeting options, cached on the device) to the RPC whenever it
changes, and again after the node restarts; a listener that starts later gets the last one. Both routes need a
paired `read` or `control` client and answer 503 `locations_unavailable` until a catalog arrives. The country list
is small; a country with its states and cities is fetched one at a time, so no answer carries the whole catalog
(about 900 KB for IPRoyal). Codes are what `POST /v1/location` takes. The catalog holds public provider data only:
no account, credential or session.
