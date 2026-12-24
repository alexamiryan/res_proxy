# Shared formats

Everything the platforms exchange or must compute identically. The Android app (Kotlin), the Chrome extension
(TypeScript) and the iOS app (Swift, `ios/ResProxyCore`) each implement these, and each runs its tests against the vectors in
`test-vectors/`. A change here needs all implementations (and the vectors) updated in the same commit.

| File | Checked by |
|---|---|
| `test-vectors/backup-payload.json` | the decrypted payload both backups below must equal |
| `test-vectors/backup-android.txt` | made by Android (`WRITE_VECTORS=1 ./gradlew testDebugUnitTest --tests '*writeAndroidVector'`); Chrome and iOS open it |
| `test-vectors/backup-chrome.txt` | made by Chrome (`WRITE_VECTORS=1 npm test`); Android and iOS open it |
| `test-vectors/backup-ios.txt` | made by iOS (`cd ios/ResProxyCore && WRITE_VECTORS=1 swift test`); Android and Chrome open it |
| `test-vectors/presets.json` | provider credential building (input profile → expected endpoint), residential and ISP / mobile |
| `test-vectors/push-lan.json` | config push LAN session: keys → commit, code, key, ciphertext |
| `test-vectors/providers.json` | pasted proxy lists and provider API answers (IPRoyal `/me` and orders, mobileproxy.space, Geonode usage) → parsed values |

Passphrase of both backup vectors: `correct horse battery staple`.

## Backup (`resproxy-backup-v1:`)

Text: `resproxy-backup-v1:` + base64(UTF-8 JSON envelope). Readers ignore whitespace inside the base64 (messengers wrap
long lines).

```json
{ "kdf": "pbkdf2-sha256", "iter": 210000, "salt": "<b64 16 bytes>", "iv": "<b64 12 bytes>", "data": "<b64 ciphertext+tag>" }
```

- Key: PBKDF2-HMAC-SHA256(passphrase as UTF-8, salt, iter) → 256-bit AES key. Readers use `iter` from the envelope.
- Cipher: AES-256-GCM, 128-bit tag appended to the ciphertext (Java / WebCrypto layout), AAD = the ASCII prefix
  `resproxy-backup-v1:`.
- Plaintext: the payload JSON below. A wrong passphrase and a damaged backup are indistinguishable (tag check fails).
- Base64 is standard with padding.

### Payload

```json
{
  "version": 1,
  "createdAt": 1762300000000,
  "settings": { …AppSettings… },
  "accounts": [ { "provider": "IPROYAL", "username": "", "password": "", "apiToken": "", "apiLogin": "", "apiPassword": "", "apiToken2": "", "proxies": [] } ],
  "chain": null,
  "apiKeys": { "abuseIpDb": "", "ipqs": "", "proxycheck": "", "ipapiIs": "", "scamalyticsUser": "", "scamalyticsKey": "", "scamalyticsHost": "" },
  "vpnProfiles": [ { "id": "a1b2c3d4", "name": "Proton NL", "config": "<wg-quick .conf text>" } ],
  "mullvadNumber": "1234567890123456",
  "mullvadDevice": null
}
```

Rules every implementation follows:

- **Unknown fields are kept or ignored, never an error**, at every level (kotlinx `ignoreUnknownKeys`; the extension
  keeps them so they survive a round trip). New fields always get a default.
- Writers include every field (kotlinx `encodeDefaults = true`), enums as their names, sets as arrays, maps with enum
  keys as JSON objects keyed by the enum name.
- `settings.wasConnected` is `false` and `settings.sessionId` is `""` in exports: the importing side starts disconnected.
- `chain` is the legacy single VPN config (old Android backups). On import, when `vpnProfiles` is empty and
  `chain.config` is set, it becomes a profile and, if `settings.vpnExit` is empty, the selected VPN.
- The Mullvad device key is per install by default: only `mullvadNumber` travels and each install registers its own
  WireGuard key as a Mullvad device when it first connects. An import keeps the local device if the number is unchanged.
- `mullvadDevice` (`{id, name, privateKey, publicKey, ipv4, ipv6}` or `null`) is set only when the user opts in at
  export ("Share Mullvad device"). The importing install then uses that device; if it had a different one of its own
  on the same account, it removes that one from the account (frees a slot). Installs sharing a device must never be
  connected at the same time.
- Import replaces accounts, settings, API keys and VPN profiles. Exception: each device picks its own ISP / mobile IP, so
  the importer keeps its `proxyId` while it names a proxy of the imported `provider` + `proxyType`.

### Account

One per provider (`accounts` is keyed by `provider`; a later entry with the same provider wins).

| Field | Notes |
|---|---|
| `provider` | `IPROYAL` \| `GEONODE` \| `MOBILEPROXY` (mobileproxy.space) \| `GENERIC` |
| `username`, `password` | residential proxy login |
| `apiToken` | IPRoyal: residential API token (`resi-api.iproyal.com`, locations + traffic left). mobileproxy.space: API token |
| `apiToken2` | IPRoyal: main API token (`apid.iproyal.com`, `X-Access-Token`): ISP / mobile orders and their expiry |
| `apiLogin`, `apiPassword` | Geonode dashboard login (locations, usage) |
| `proxies` | ISP and mobile proxies: `[StaticProxy]`, default `[]` |

`StaticProxy`: `{id, type, name, host, httpPort, socksPort, username, password, country, rotateUrl, expiresAt, remoteId}`.
`type` is `ISP` \| `MOBILE`; ports `0` = protocol not offered; `rotateUrl` = change-IP link (mobile); `expiresAt` epoch
ms (0 = unknown); `remoteId` = the provider's id when the entry came from its API (refreshes update those entries and
keep the ones added by hand). All strings default `""`, numbers `0`, `id` random 8 chars.

Proxy types per provider (first = default): IPRoyal `RESIDENTIAL, ISP, MOBILE`; Geonode `RESIDENTIAL, ISP`;
mobileproxy.space `MOBILE`; Custom `RESIDENTIAL`.

### AppSettings (schema 5)

| Field | Type / default | Notes |
|---|---|---|
| `schema` | int, 5 | below 2: kill switch, auto-connect, auto-rotate on, threshold SUSPICIOUS, 10 rotations. Below 3: lifetime 1440 → 10080. Below 4 (or `chains` empty): one chain is built from the legacy fields (see Chains). Below 5: `lowDays` 3 (the old default) → 5 |
| `provider` | `IPROYAL` \| `GEONODE` \| `MOBILEPROXY` \| `GENERIC` | `GENERIC` is "Custom" in the UI |
| `location` | `{country, countryName, state, stateName, city, cityName}` | codes are provider targeting tokens, names for display |
| `sessionId` | string | current sticky session |
| `connection.protocol` | `SOCKS5` \| `HTTP` | Chrome without the helper uses the provider's HTTP gateway for IPRoyal/Geonode |
| `connection.sticky` | bool, true | |
| `connection.lifetimeMinutes` | int, 10080 | Geonode caps at 1440 |
| `connection.gateways` | `{PROVIDER: {host, port}}` | empty host / port 0 = preset default |
| `connection.tunnelMode`, `splitMode`, `apps` | Android only | per-app split; Chrome keeps them for round trips |
| `connection.siteSplitMode`, `sites` | Chrome only | `ALL` \| `ONLY_SELECTED` \| `EXCEPT_SELECTED`, domains (subdomains included); Android keeps them |
| `killSwitch` | bool, true | failures block traffic instead of disconnecting |
| `autoConnect` | bool, true | reconnect on boot / browser start if `wasConnected` |
| `wasConnected` | bool | |
| `recheckOnConnect` | bool, true | gate traffic on the reputation check |
| `autoRotate` | bool, true | |
| `rotateThreshold` | `SUSPICIOUS` \| `BAD` | accept an IP whose verdict severity is below this (SUSPICIOUS = only clean) |
| `maxRotations` | int, 10 | unused: auto-rotate has no limit (10 quick tries, then one every 20 s); kept so backups round-trip |
| `healthIntervalSec` | int, 30 | 10–600 |
| `savedLocations` | `{PROVIDER: Location}` | restored when switching provider |
| `chainEnabled` | bool | reach the proxy through the VPN in `vpnExit` |
| `vpnExit` | string | `wg:<profile id>` or `mullvad:<country \| country-city \| relay hostname>` |
| `bypassLan` | bool, true | |
| `sessions` | `{"PROVIDER\|country\|state\|city": {id, createdAt, lifetimeMinutes}}` | sticky session per place; expired one minute early |
| `tailnet` | `{enabled: false, hostname: "", controlUrl: "", acceptInbound: true, loopbackPorts: [], acceptRoutes: true, controlRpc: false}` | Android and iOS (Chrome keeps it). `enabled` mirrors the active chain's `tailnet` (see Chains). `hostname` empty = `resproxy-<model>`, `controlUrl` empty = Tailscale, `loopbackPorts` sorted unique 1–65535 (`acceptInbound` and `loopbackPorts` Android only). `acceptRoutes`: use subnet routes other devices advertise (Android and iOS). `controlRpc`: the control RPC on the tailnet (Android only, off by default; travels in backups, not in pushes, turned off when the phone leaves the tailnet; client pairings and the server key are per install, never in a backup). The auth key and node key are per install and never in a backup |
| `proxyType` | `RESIDENTIAL` \| `ISP` \| `MOBILE`, `RESIDENTIAL` | which product of `provider` is used |
| `proxyId` | string | selected `StaticProxy.id` for ISP / mobile; gone or empty = first proxy of that type |
| `keepIp` | `[ProxyType]`, `["ISP"]` | never change the IP on its own (no auto-rotate, no dead-exit switch); New IP / picking another IP asks twice |
| `balanceAlerts` | bool, true | notify when traffic or time runs low |
| `lowTrafficMb` | int, 1024 | traffic left below this (MiB) |
| `lowDays` | int, 5 | a proxy / plan expiring within this many days |
| `chains` | `[Chain]` | saved chains (see Chains), in the order the apps show them (chips, widget; the user can reorder them); never empty after decoding |
| `activeChain` | string | `Chain.id` in use; unknown or empty = the first chain |
| `rules` | `[Rule]`, `[]` | site rules, first match wins (see Rules) |
| `badIpAction` | `BLOCK` \| `WARN`, `BLOCK` | default for chains without their own `badIpAction` (chains saved before it existed); see Chains |
| `dnsServers` | `[DnsServer]`, `[]` | saved DNS servers `{id, name, address}` that `dns` and chains pick from; `address` is `https://…` (DoH), `tls://host[:port]` (DNS over TLS, port 853) or an IP / `ip:port` / `[ipv6]:port` (DNS over TCP, port 53) |
| `dns` | `{mode, servers}`, `{AUTO, []}` | DNS of chains whose `dns.mode` is `DEFAULT`; `mode` `AUTO`, `TAILNET` or `CUSTOM` (a stored `DEFAULT` reads as `AUTO`) |

### Chains

A chain is the path apps' internet traffic takes: up to three hops, each kind at most once, in the order listed, a
`PROXY` hop only last. No hops = direct. The exit is the last hop.

`Chain`: `{id, name, hops: [Hop], dns: {mode, servers}, badIpAction, tailnet}`; `id` random 8 chars, `name` shown on the home screen.
`tailnet` (bool; missing = the settings' `tailnet.enabled`, filled in when decoding; always `true` with an `EXIT` hop):
the tailnet node runs while this chain is the active one. It runs only while ResProxy is on: turning it off stops
everything, the tailnet included. `tailnet.enabled` mirrors whether the node is needed: the active chain has it on, or an
enabled rule with sites targets a chain that has (`tailnetNeeded`). Setting `tailnet.enabled` and saving (the
switch on the home screen / Tailnet page / older code) sets the active chain's `tailnet`, as with the other legacy fields.
`badIpAction` (`BLOCK` \| `WARN`; missing or unknown = the settings' `badIpAction`, filled in when decoding): with a
proxy exit whose verdict reaches `rotateThreshold`, block traffic (and auto-rotate) or only warn. Exits without a proxy
(VPN, exit node, direct) always only warn, and their traffic doesn't wait for the check: it flows once the chain
answers, and the IP is checked in the background.

`Hop`: `{kind, exitNode, exitNodeName, vpn, provider, proxyType, proxyId, location}`, unused fields at their defaults
(`""`, `IPROYAL`, `RESIDENTIAL`, empty location). A hop of an unknown kind is dropped when decoding, and so is any hop
after a `PROXY` hop or a repeated kind.

| `kind` | Fields | Notes |
|---|---|---|
| `EXIT` | `exitNode` (tailnet node StableID), `exitNodeName` (display) | a tailnet exit node: one of the user's devices or a Mullvad exit node of the tailnet. Needs this install in a tailnet |
| `VPN` | `vpn` | same syntax as `vpnExit`: `wg:<profile id>` or `mullvad:<country \| country-city \| relay hostname>` |
| `PROXY` | `provider`, `proxyType`, `proxyId`, `location` | as the legacy fields of the same names; sticky sessions stay in `sessions` (per provider + place) |

`dns.mode`: `DEFAULT` (missing = this: the settings' `dns`), `AUTO`, `TAILNET` or `CUSTOM`. `TAILNET`: the tailnet's own
DNS settings (its admin console's nameservers and split DNS), as Tailscale's "Use Tailscale DNS": a name under a split-DNS
domain is asked of that domain's servers, any other of the global nameservers; with none set, as `AUTO`. Servers on
tailnet addresses or accepted subnet routes are asked through the tailnet, every other one through the chain (the engine
gets the address `tailnet`). Without a running tailnet it is `AUTO`. `servers` are `DnsServer.id`s or literal
addresses (same syntax as `DnsServer.address`); unknown ids are skipped. Deleting a saved server removes its id
everywhere, and a `CUSTOM` list left empty becomes `AUTO`. `AUTO`: a proxy exit resolves names itself; a VPN exit uses the DNS of its
config; an exit node gets 1.1.1.1 through it; no hops = the network's resolver. `CUSTOM`: `servers` in order, each asked through the chain (DoH and DoT
servers' own names are resolved by the exit, as for `AUTO`); with a proxy exit names are
then resolved first and the proxy is given the IP. Names are never resolved outside the chain.

Legacy fields: the active chain is mirrored into `provider`, `proxyType`, `proxyId`, `location` (from its `PROXY` hop,
unchanged when it has none), `chainEnabled` and `vpnExit` (from its `VPN` hop: `chainEnabled` = it has one; `vpnExit`
unchanged when it hasn't) on every save, so Chrome and older builds keep working. Decoding a schema < 4 settings or
backup (or `chains` empty) builds one chain `{id: "main", name: "My chain"}` with a `VPN` hop (`vpn` = `vpnExit`) when
`chainEnabled` and `vpnExit` is set, then a `PROXY` hop from the legacy fields, and makes it active. An import of schema 4 or
later keeps its `chains`; the legacy fields are derived again.

One tailnet node has one exit-node setting: every chain in use at once (the active chain and the targets of rules)
must name the same exit node (or none). Only one WireGuard tunnel runs at a time: a rule's chain may use the active
chain's VPN (it shares that tunnel) or, when the active chain has none, bring its own (the first such chain). A rule
whose chain breaks either limit is kept but its sites are refused (never sent through another chain), with a warning.

Direct (`directLight`): the active chain has no hops, its DNS is automatic or
the tailnet's (`dnsAddresses` empty or `["tailnet"]`) and no enabled rule has sites. With the tailnet's DNS the light
tunnel's DNS server (100.100.100.100) answers tailnet names itself and passes every other query as it is to the tailnet's
nameservers (split DNS, else global; e.g. a NextDNS DoH URL), asked directly; without global nameservers only the
tailnet's and split-DNS domains go to it (iOS) or the network's DNS answers the rest (Android). Then the apps run it as the light tunnel: only the tailnet's
ranges and accepted subnet routes go into the VPN (nothing when the chain has the tailnet off), everything else goes out directly with the
device's own IP, which is checked in the background (warn only: on connect, after every network switch and every 30
min). No kill switch applies (iOS leaves `includeAllNetworks` off; Android keeps the full tunnel while "Block
connections without VPN" is on). Custom DNS servers or a site rule need to see all traffic, so those keep the full tunnel.
Nothing is stored for it: it follows from the settings.

### Rules

`Rule`: `{id, name, enabled: true, match: [string], target}`. `match` entries: a domain (subdomains included,
lowercase, no scheme), an IP, or a CIDR. Every entry goes through `normalizeMatch` when it is typed and again when
the plan is made (vector: `rules.json` → `normalize`): trim and lowercase; drop a `scheme://`; `[v6]:port` → `v6`;
`ip/prefix` with a valid prefix length stays a CIDR; otherwise cut at the first `/`, `?` or `#`, drop `user@`, drop a
`:port` (not from a bare IPv6 address), drop a leading `*.` / `.` and a trailing `.`. The result must be an IPv4 or
IPv6 address, a CIDR, or a name of ASCII labels (`a-z 0-9 - _`, 1–63 characters, not starting or ending with `-`,
not all-numeric unless it is an IPv4 address); anything else is dropped (the editor says so), never sent. The relay
skips an entry it can't parse instead of refusing the whole table. `target`: a `Chain.id`, `DIRECT` (the device's own connection, no chain) or
`BLOCK`. Rules apply to apps' internet traffic only (tailnet devices are routed first). A rule whose target chain is
gone is skipped; a disabled rule or one with no `match` too. A rule naming the active chain ends the search there. Domains
match the name an app asked for; IPs and CIDRs only connections made to an IP address (names are never resolved to
match a rule). A rule's chain runs next to the active one with its own reputation check: its sites are refused until its
exit IP passes (or the chain's `badIpAction` is `WARN`); rule chains never rotate. Android and Chrome store them for
round trips (iOS runs them).

### Chain links

A chain to copy to another device: `resproxy://chain?d=<base64url(JSON), no padding>` (anything after `&` is ignored),
shown as a link and a QR code. JSON: `{v: 1, chain: Chain, vpnProfile?: VpnProfile}`.

- Sender: static proxy picks (`proxyId`) are dropped (the receiver uses its own account's proxies), saved DNS server ids
  become their addresses, a missing `badIpAction` gets the settings-wide one. `vpnProfile` (with its private key) only
  when the user ticks it, and only for the chain's own `wg:` hop. Mullvad hops carry the place only, never a device;
  accounts and passwords never travel.
- Receiver: shows the chain first; adds it under a new id, a free name (`Work`, `Work 2`, …); an included profile is
  added under a new id unless the same config already exists (then the hop points at that one); DNS addresses equal to
  a saved server's address become that server again. Hops the device can't use yet show as missing.

The Import page (Settings → Import; iOS scans QR codes itself, on Android the camera app opens a scanned link in the
app; vector: `test-vectors/chain-links.json`) takes a QR code, pasted text, a file or such a link and
classifies it: a chain link, a backup (`resproxy-backup-v1:`), a WireGuard config (`[Interface]` that parses; named after
the endpoint's first label or the file name), proxy lines (the pasted-list parser), else nothing.

Sending over the tailnet ("Send to your device" in the share sheet): the sender connects through its tailnet node to
TCP port 47331 on the receiver's tailnet IP, writes the link (≤ 64 KB, nothing else) and closes its side; the receiver
answers one line, `ok` or `error: <why>`. The receiver accepts only devices of its own tailnet user (tsnet WhoIs; not
tagged, not shared in), queues at most 5 (the same link once) and shows the usual preview: nothing is saved without
the user. Android receives (notification → Import preview); iOS only sends (no inbound). Never log the link.

## Config push

Settings → Backup & transfer → Push to other devices: copies all of the setup, or chosen parts, to other ResProxy
installs on the same LAN, over Bluetooth or over the tailnet. Android and iOS send and receive; Chrome does neither.

**Accept window.** A device takes pushes only while the user has "Accept configs" on (Backup & transfer, and the first
-run screen). It turns itself off after 10 minutes. Its end time is kept outside settings, so it is never in a backup
(Android `files/accept_until`, iOS App Group `accept-configs.json`). While it is on, the device listens on LAN and, if
the tailnet runs, on the tailnet, advertises itself on the LAN and over Bluetooth (where it can), and shows a pairing
QR code. Every push that arrives shows a preview first, and nothing changes until the user taps Apply.

### Payload

The same UTF-8 JSON on both transports, at most 1 MiB:

```json
{ "v": 1, "createdAt": 1762300000000, "from": "Pixel 8", "full": false, "parts": ["REPUTATION"],
  "backup": { …Backup payload… }, "tailnetAuthKey": "" }
```

- `backup.settings` is the sender's whole settings, with `wasConnected` false, `sessionId` "", `sessions` {} and
  `proxyId` "". The receiver reads from it only the fields of the parts it applies.
- `backup.mullvadDevice` is always null: a Mullvad device never travels in a push.
- Secrets travel only with their part. Without it, `accounts` [], `apiKeys` all "", `vpnProfiles` [],
  `mullvadNumber` "" and `tailnetAuthKey` "".
- `full` true: `parts` lists every part.
- Unknown parts are ignored.

| Part | Carries | Applied as |
|---|---|---|
| `PROVIDERS` | `accounts` | each account replaces the receiver's account of the same provider; other providers stay. The receiver's `proxyId` stays while it names one of its proxies |
| `VPN` | `vpnProfiles`, `mullvadNumber` | profiles upserted by `id` (none deleted); the Mullvad number set when not empty. The same number keeps this install's device |
| `REPUTATION` | `apiKeys`; `recheckOnConnect`, `autoRotate`, `rotateThreshold` | replaced |
| `TAILNET` | `tailnetAuthKey`; `tailnet.controlUrl`, `tailnet.acceptRoutes` | auth key replaced when not empty (a device that already joined stays logged in); the two settings replaced |
| `CHAINS` | `chains`, `badIpAction`, the `dnsServers` the chains name | chains upserted by `id` (existing ones keep their place, new ones are appended in the sender's order); a `PROXY` hop keeps the receiver's own `proxyId` when its chain of that id had a proxy hop of the same provider and type; the servers upserted by `id`; `activeChain` stays |
| `RULES` | `rules` | the list replaced (order matters). Rules whose chain the receiver lacks are skipped as usual |
| `DNS` | `dnsServers`, `dns` | servers upserted by `id`, `dns` replaced |
| `PROTECTION` | `killSwitch`, `autoConnect`, `bypassLan`, `keepIp`, `balanceAlerts`, `lowTrafficMb`, `lowDays`, `healthIntervalSec` | replaced |
| `CONNECTION` | `connection` (protocol, sticky, lifetime, gateways, split tunnelling: `tunnelMode`, `splitMode`, `apps`, `siteSplitMode`, `sites`) | replaced |

- **Full** is applied as a backup import: it replaces everything and disconnects, then applies `TAILNET`. The receiver
  keeps its own `tailnet.hostname` and `tailnet.enabled`.
- **Preview.** It names the transport and, for LAN / Bluetooth, the peer's address; the payload's `from` is shown as
  the name the sender gave (not verified). It lists, as warnings, everything that can send traffic or logins
  somewhere new: gateway overrides (`connection.gateways`), chains that replace the active chain or change its hops,
  `DIRECT` rules, DNS server addresses and `dns`, and the tailnet coordination server.
- **Partial** never disconnects. The settings are saved through the usual reconcile, so a changed active chain is
  rebuilt live.
- A push never sets these: the provider, location and proxy selection; `activeChain` (except full); `wasConnected`;
  sessions; `tailnet.hostname`, `enabled`, `acceptInbound`, `loopbackPorts`, `controlRpc`; the Mullvad device; the tailnet node
  state.

### Tailnet transport (TCP 47332)

The tailnet already encrypts and authenticates, so there is no extra crypto here.

- **Listener.** The receiver's tailnet node listens on port 47332 only while the window is open. That port is not
  the chain inbox's 47331.
- **Hello.** On connect, the receiver writes one line,
  `{"t":"hello","v":1,"name":"<device name>","platform":"android"|"ios"}`.
- **Probe.** A sender that only probes closes the connection at this point. Probing is how senders discover devices:
  online peers that aren't Mullvad nodes, 3 s each, a few at a time.
- **Send.** Otherwise the sender writes the payload JSON and closes its side. The receiver answers one line, `ok` or
  `error: <why>`.
- **Who may send.** Any device of the tailnet may push. The receiver records the sender's tailnet name, and whether the
  sender is the node user's own untagged device (`own`), from tsnet WhoIs and never from the payload. The preview
  flags any other device.
- **Queue.** At most 3 pushes wait for the user.
- **Never log the payload.**

### LAN transport (Bonjour `_resproxy._tcp`, TCP 47332 or any free port)

- **Advertising.** The receiver's app listens on all interfaces, on 47332 or any free port if that one is taken
  (several Android users on one phone share the ports), and advertises `_resproxy._tcp`, with the device
  name as the instance name and TXT `v=1`, `platform=android|ios`.
- **Why encrypt.** Anyone on the network could advertise or listen, so each session runs an ephemeral X25519
  exchange.
- **Code.** The user types the 6-digit code shown on the receiver into the sender. The sender sends nothing secret
  until the code matches.
- **Commit first.** The sender commits to its key before the receiver reveals its own, so a man in the middle gets
  one guess at the code per session.
- **Guess limit.** A session counts as a failed guess once the receiver has sent its key and no valid payload arrives.
  After 5 such sessions in one window the receiver closes the window and tells the user why.
- **Frames.** One JSON object per line, in this order:

1. R → `{"t":"hello","v":1,"name":"…","platform":"…"}`
2. S → `{"t":"commit","c":"<b64 SHA-256(Spub)>","name":"<sender's device name>"}`. The name is only for R's code
   dialog and is not trusted.
3. R → `{"t":"key","k":"<b64 Rpub>"}`
4. S → `{"t":"key","k":"<b64 Spub>"}`. R checks it against the commit, else `error`.
5. Both compute the code: the first 4 bytes of SHA-256(`"resproxy-push-code"` ‖ Rpub ‖ Spub), read as a big-endian
   uint32, mod 1 000 000, zero-padded to 6 digits. R shows it, and the user types it on S. If it doesn't match, S
   sends `{"t":"cancel"}` and stops.
6. S → `{"t":"data","iv":"<b64 12 bytes>","d":"<b64 ciphertext+tag>"}`. Before sending it S shows the **confirm
   code**: the first 4 bytes of SHA-256(`"resproxy-push-confirm"` ‖ Rpub ‖ Spub), read as a big-endian uint32,
   mod 1 000 000, zero-padded to 6 digits.
   - Key: HKDF-SHA256 with ikm X25519(own private, peer public), salt Rpub ‖ Spub, info `"resproxy-push-v1"`, 32
     bytes.
   - Cipher: AES-256-GCM, 128-bit tag appended, AAD `"resproxy-push-v1"`.
   - Plaintext: the payload.
7. R decrypts and checks the payload, then asks its user to type the confirm code shown on the sending device (3
   tries, within the 3 minutes). Only then does it reply `{"t":"ok"}` and show the preview. A wrong code three times,
   Cancel or the timeout → `{"t":"error","m":"<why>"}`, the payload is thrown away, and the session counts as a
   failed guess. Why: the first code only protects the sender (a man in the middle gets one guess), but a rogue
   sender on the same network computes it for its own session; the confirm code travels from the real sender's
   screen to the receiver through the user, so a payload from any other device can't be applied.

- **Rules.**
  - Keys are raw 32-byte X25519, and base64 is standard with padding.
  - Either side may send `{"t":"cancel"}` or `{"t":"error","m":…}` at any step and close the connection.
  - Each step times out after 15 s, except waiting for the data, which times out after 3 min.
  - R handles one session at a time.
  - R accepts LAN connections only on its Wi-Fi / Ethernet addresses (not the tunnel, not cellular).
- **Vector.** `test-vectors/push-lan.json` holds fixed keys, IV and plaintext, with the expected commit, code, confirm
  code, key and data. Android and iOS check it.
- **Discovery.** Bonjour needs multicast, which many Wi-Fi networks and phones in power saving drop. Android holds a
  Wi-Fi multicast lock while it advertises or browses, retries a resolve that failed, and tries every address a
  resolve gives (IPv4 first). iOS keeps push connections off its own tunnel (`prohibitedInterfaceTypes` other and
  cellular). Where discovery still fails, the QR code below carries the addresses.

### QR pairing (`resproxy://push`)

While the window is open the receiver shows a QR code with a link that lets a sender connect straight away, without
Bonjour and without the 6-digit code: scanning it is what proves which device the sender meant.

```
resproxy://push?v=1&n=<name>&p=android|ios&k=<Rqr>&s=<secret>&a=<host:port>,<host:port>&b=1
```

- `k`: the window's X25519 public key, `s`: a 16-byte random secret, both unpadded base64url. Both are new for each
  window and live only in memory (a restarted app shows a new code).
- `n`: the device name, percent-encoded (UTF-8). `p`: its platform.
- `a`: the receiver's LAN listener as IPv4 `host:port` (Wi-Fi / Ethernet addresses, not the tunnel's), comma-separated;
  may be empty. A sender keeps only private or link-local IPv4 addresses (10/8, 172.16/12, 192.168/16, 169.254/16) with
  a port 1–65535 and drops every other entry (public, CGNAT, loopback, IPv6, names). Vector: `filteredLink`.
- `b=1`: the receiver also advertises over Bluetooth; the sender finds it by the id `i` = the first 4 bytes of
  SHA-256(Rqr) as lowercase hex.
- Unknown parameters are ignored; a link without `k` or `s` is not a pairing link.
- Android has no QR scanner: the camera app opens the link, which opens the app's Push page. iOS scans in the app
  (Push page → Scan QR code, or Import) and opens the link too.
- **A link from outside the app** (a link opened from a browser, a chat or the camera app; on iOS anything but its own
  scanner) could come from anyone, so the Push page starts with no part ticked (never "Everything") and Send first
  asks: "Send <parts> to <name> at <addresses / Bluetooth>? Only if you scanned this code on your own device's
  screen." The pending link is forgotten after one send (whatever the result) or when the page is left.
- **Replay.** R remembers every Spub it accepted in the window and answers `error` to a `qr` frame that repeats one.

The sender tries the addresses (3 s each), then Bluetooth, and runs this instead of steps 2–7 above:

1. R → `{"t":"hello",…}` as above.
2. S → `{"t":"qr","k":"<b64 Spub>","iv":"<b64 12 bytes>","d":"<b64 ciphertext+tag>"}` with a fresh Spub.
   - Key: HKDF-SHA256 with ikm X25519(own private, peer public: R uses its window key), salt secret ‖ Rqr ‖ Spub, info
     `"resproxy-push-qr-v1"`, 32 bytes.
   - Cipher and AAD as in step 6; the plaintext is the payload.
3. R → `{"t":"ok"}`, or `{"t":"error",…}` when it can't decrypt (wrong or old QR code).

- A `qr` frame that doesn't decrypt reveals nothing and is not counted as a guess (the secret is 128 bits).
- **Vector.** `test-vectors/push-qr.json`: fixed keys, secret, IV and plaintext with the expected key, data and BLE id,
  and a link with its parsed fields. Android and iOS check it.

### Bluetooth transport (BLE + L2CAP)

Same frames, code and QR sessions as the LAN, carried by a Bluetooth LE L2CAP connection-oriented channel (a byte
stream). Android 10+ and iOS; both sides need Bluetooth on. iOS advertises only while the app is on screen.

- **Advertising.** The receiver advertises, connectable, the service `5c2a7f30-6d1e-4b8a-9f3c-2e7d1a4b9c01` (no name:
  it doesn't fit). Its GATT service has one readable characteristic, `5c2a7f30-6d1e-4b8a-9f3c-2e7d1a4b9c02`, holding
  UTF-8 JSON `{"v":1,"name":"…","platform":"android"|"ios","psm":<int>,"i":"<id>"}`.
- **PSM.** The receiver listens on an L2CAP channel without Bluetooth encryption or pairing (Android
  `listenUsingInsecureL2capChannel`, iOS `publishL2CAPChannel(withEncryption: false)`); `psm` names it. The frames'
  own X25519 / AES-GCM protect the data.
- **Sender.** Scans for the service, connects to each new device's GATT, reads the characteristic, disconnects, and
  lists the device as Bluetooth. Sending opens the L2CAP channel to `psm` and runs the session.
- One session at a time across LAN and Bluetooth; the guess limit counts both.

## Provider presets

Given a profile (account + settings + session), each preset builds the upstream endpoint. Targeting values are
normalized to lowercase `[a-z0-9]` ("New York" → `newyork`); empty means "any".

- **IPRoyal** (`geo.iproyal.com`, SOCKS5 32325 / HTTP 12321): parameters go on the password:
  `pass_country-us_state-newyork_city-newyork_session-<id>_lifetime-7d`. Existing `_country-…` etc. suffixes are
  stripped first. Lifetime: `Nd` if whole days, `Nh` if whole hours, else `Nm`; 1 min – 7 days.
- **Geonode** (`proxy.geonode.io`; HTTP 9000 rotating / 10000 sticky, SOCKS5 11000 / 12000): parameters go on the
  username: `user-type-residential-country-fr-city-paris-session-<id>-lifetime-<min>`; lifetime capped at 1440.
- **Custom**: credentials verbatim (password not trimmed); SOCKS5 1080 / HTTP 8080 defaults.
- **ISP / mobile** (`proxyType` not `RESIDENTIAL`, profile carries the selected `static` proxy): host, username and
  password verbatim (trimmed), no targeting or session; gateway overrides don't apply. Protocol: the chosen one if the
  proxy has a port for it, otherwise the one it has (SOCKS5 first).
- Pasted proxy lists, one per line: `host:port:user:pass`, `user:pass@host:port`, or `socks5://` / `http://user:pass@host:port`;
  an `http(s)://…` URL after whitespace on the same line is the change-IP link. CSV lines (files exported from a
  dashboard): fields split on `,` `;` or tab, surrounding quotes stripped; with at least 4 fields and a numeric second one
  they are `host, port, username, password[, change-IP link]`, otherwise the line is read as above (a header row is
  skipped as not a proxy). The same rules apply to a loaded text / CSV file. A plain port is HTTP unless the scheme
  says SOCKS5. IPRoyal ISP: HTTP 12323 ↔ SOCKS5 12324 (the other port is filled in). Duplicates (same host, ports and
  username) are merged.

## Rotation

- Residential: New IP = new sticky session.
- ISP: New IP = the next ISP proxy of the account (wraps around). Auto-rotate (when the type isn't in `keepIp`) tries
  each other proxy once, then waits for the user.
- Mobile: New IP = GET the proxy's `rotateUrl` (mobileproxy.space: with `format=json`), wait ~15 s, check again; without
  a link, like ISP. Auto-rotate as residential (paced, no limit).
- An ISP IP often comes back as hosting (SUSPICIOUS): the blocked message says so and points at the threshold setting.
- With the type in `keepIp`: nothing rotates automatically; a bad verdict blocks traffic (as with auto-rotate off) until
  the user acts. Manual changes ask twice.

## Balances (not in backups)

Fetched about every 30 min (after a failure again from 2 min on) while an account has API access; shown per provider; alerts once per crossing (re-armed when the
value recovers). Traffic alerts: below `lowTrafficMb`, and below 5% of the traffic bought where the provider reports
it (Geonode only). Each limit has its own alert, but only the lowest one crossed is due, so passing both at once
notifies once. Proxies with the same expiry (one order) share one expiry alert.

- IPRoyal residential: `GET https://resi-api.iproyal.com/v1/me`, `Authorization: Bearer <apiToken>` → `available_traffic`
  (GB, float) = traffic left.
- IPRoyal ISP: `GET https://apid.iproyal.com/v1/reseller/orders?product_id=9&page=1&per_page=100&status=confirmed`
  (product 9 = "ISP Dedicated"; `product_id` and `page` are required although the docs call them optional, else 422; the
  product list has no mobile proxies, so their expiry isn't available),
  `X-Access-Token: <apiToken2>` → `data[].expire_date` (`YYYY-MM-DD HH:MM:SS`, taken as UTC), `product_name`,
  `proxy_data.ports` (`"http|https"`, `socks5`), `proxy_data.proxies` (strings `ip:port:user:pass` or `ip`, or objects with
  `ip`/`host`, `username`, `password`). A proxy whose host appears in an order gets that order's expiry; otherwise the
  soonest expiry of the matching product type (`product_name` containing "mobile"/"4g" = mobile, else ISP) is shown.
- Geonode: `GET https://monitor.geonode.com/monitor-light/proxies`, Basic auth (dashboard login, else proxy login) →
  `data.bandwidth.data`: `default` = bytes used, `totalBandwidthInGB` = GB bought (GB = 1e9). Traffic left = total − used,
  at least 0; without a total it's an error, never the used figure. Low-traffic alert like IPRoyal.
- mobileproxy.space: `GET https://mpsapi.com/api.html?command=get_my_proxy`, `Authorization: Bearer <apiToken>` → JSON
  array (numbers may be strings): `proxy_id`, `proxy_exp` (`YYYY-MM-DD HH:MM:SS`, taken as UTC+3), `proxy_hostname`,
  `proxy_host_ip`, `proxy_http_port`, `proxy_socks5_port`, `proxy_login`, `proxy_pass`, `proxy_geo`, `proxy_operator`,
  `proxy_change_ip_url`. Each becomes a `MOBILE` proxy with `remoteId` = `proxy_id`. `command=get_balance` →
  `{"status":"ok","balance":1500.00}` (RUB). Errors are HTTP 200 with `{"status":"err","message":…}`; identical
  requests at most every 5 s.
- Session IDs: 8 chars `[a-z0-9]`. Session parameters only with sticky on and a session ID set.

## Reputation verdict

Sources: ipapi.is, proxycheck.io, ip-api.com, four DNSBLs (Spamhaus ZEN, SpamCop, Barracuda, UCEPROTECT L1) without
keys; AbuseIPDB, IPQualityScore, Scamalytics with keys. Verdict = worst reason; CLEAN needs at least one **risk
source** (ipapi.is, proxycheck.io, AbuseIPDB, IPQualityScore, Scamalytics) to have answered, otherwise UNKNOWN
(ip-api.com and the DNSBLs alone can make an IP worse, never clean). Vector: `test-vectors/reputation.json`.

- BAD: Tor exit; listed on a DNSBL; flagged abuser (ipapi.is); recent abuse (IPQS); AbuseIPDB ≥ 50; IPQS ≥ 85;
  Scamalytics high / very high.
- SUSPICIOUS: datacenter/hosting; AbuseIPDB 1–49; IPQS 75–84; Scamalytics medium; proxycheck risk ≥ 67; VPN flag
  from ≥ 2 sources.
- Being detected as a proxy is informational only (residential proxies always are).
- Scamalytics gives every account its own API host (`apiNN.scamalytics.com`, shown with the API URL in its
  dashboard): `scamalyticsHost` holds it (a pasted URL is reduced to its host). Only `*.scamalytics.com` is used;
  empty or anything else means `api12.scamalytics.com`. Request: `https://<host>/v3/<user>/?key=<key>&ip=<ip>`.
- Spamhaus answers 127.0.0.10/11 (PBL) are not a listing; 127.255.255.x means the query was refused (source failed).
- DNSBL lookups: no answer can mean "not listed" or "the resolver failed", so each DNSBL is also asked for its test
  entry 127.0.0.2 (`2.0.0.127.<zone>`), which every DNSBL lists. The test entry not answered with an address in
  127.0.0.0/8 (or only refused) → the source failed. Otherwise: an answer in 127.0.0.0/8 that is neither refused nor
  PBL → listed; no answer → not listed; any answer outside 127.0.0.0/8 or refused → failed.
- The IP-echo answer must be one IPv4 or IPv6 address (whitespace trimmed); anything else fails the check.

## WireGuard configs

wg-quick text. `[Interface]`: `PrivateKey` (required), `Address` (required, comma list), `DNS` (IP literals only),
`MTU` (clamped 1280–1420, default 1280). `[Peer]`: `PublicKey` and `Endpoint` required, `PresharedKey`,
`AllowedIPs` (default `0.0.0.0/0, ::/0`), `PersistentKeepalive` (default 25). `#` starts a comment.
Mullvad configs are generated from the device key and a relay: DNS `10.64.0.1`, endpoint `<relay ipv4>:51820`.
