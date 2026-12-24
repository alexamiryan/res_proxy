// What each provider offers and its APIs: pasted ISP / mobile proxy lists, IPRoyal's residential `/me` and reseller
// orders, mobileproxy.space's proxy list and balance, Geonode's usage. Balances and low-balance alerts.
// Spec: shared/FORMAT.md ("Account", "Provider presets", "Balances"); vectors: shared/test-vectors/providers.json.

import Foundation

// MARK: - capability table

public extension Provider {
    /// Rotating residential pool with targeting (location card, sessions, gateway).
    var hasResidential: Bool { types.contains(.RESIDENTIAL) }
    /// Location lists from the provider's API.
    var hasLocationApi: Bool { self == .IPROYAL || self == .GEONODE }
    /// The proxy list can be imported from the provider's API ("Refresh from provider").
    var canImportProxies: Bool { self == .MOBILEPROXY }
    /// Has an API that reports traffic / time / money left.
    var hasBalanceApi: Bool { self != .GENERIC }

    /// Where the user finds the residential proxy login.
    var loginHint: String {
        switch self {
        case .IPROYAL: return "Use the proxy username and password from your IPRoyal dashboard (Residential → Proxy access) — not your website login."
        case .GEONODE: return "Use the proxy username and password from your Geonode dashboard (Proxies → Residential), usually a username like geonode_abc123."
        case .MOBILEPROXY, .GENERIC: return "Use the proxy username and password exactly as the provider shows them."
        }
    }
}

public extension Account {
    /// Whether any of the provider's APIs can be asked for a balance.
    var hasBalanceApi: Bool {
        let t = { (s: String) in !s.trimmingCharacters(in: .whitespaces).isEmpty }
        switch provider {
        case .IPROYAL: return t(apiToken) || t(apiToken2)
        case .GEONODE: return Locations.geonodeAuth(self) != nil
        case .MOBILEPROXY: return t(apiToken)
        case .GENERIC: return false
        }
    }
}

// MARK: - balances

/// A provider order (IPRoyal reseller order, or one mobileproxy.space proxy): its expiry and the hosts it covers.
public struct ProxyOrder: Codable, Equatable, Sendable {
    public var id: String
    public var type: ProxyType
    public var expiresAt: Int64
    public var hosts: [String]
    public var location: String
    public init(id: String, type: ProxyType, expiresAt: Int64, hosts: [String], location: String) {
        self.id = id; self.type = type; self.expiresAt = expiresAt; self.hosts = hosts; self.location = location
    }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: AnyKey.self)
        id = c.v("id", ""); type = c.e("type", ProxyType.ISP); expiresAt = c.int64("expiresAt", 0)
        hosts = c.strList("hosts"); location = c.v("location", "")
    }
}

/// What a provider reports about the account. Kept in the App Group (`balances.json`), never in backups.
public struct Balance: Codable, Equatable, Sendable {
    public var provider: Provider
    public var fetchedAt: Int64 = 0
    /// Residential traffic left (bytes, GB = 1e9): IPRoyal, Geonode.
    public var trafficLeftBytes: Int64?
    /// Traffic bought, where the provider says (Geonode): the 5% alert needs it.
    public var trafficTotalBytes: Int64?
    /// mobileproxy.space: account balance (RUB).
    public var money: Double?
    public var currency: String?
    /// IPRoyal ISP / mobile orders, mobileproxy.space proxies: expiries.
    public var orders: [ProxyOrder] = []
    /// Per-API failures ("Residential: …"), shown under the balance.
    public var errors: [String] = []

    public init(provider: Provider, fetchedAt: Int64 = 0) { self.provider = provider; self.fetchedAt = fetchedAt }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: AnyKey.self)
        provider = c.e("provider", Provider.GENERIC)
        fetchedAt = c.int64("fetchedAt", 0)
        trafficLeftBytes = try? c.decodeIfPresent(Int64.self, forKey: AnyKey("trafficLeftBytes"))
        trafficTotalBytes = try? c.decodeIfPresent(Int64.self, forKey: AnyKey("trafficTotalBytes"))
        money = try? c.decodeIfPresent(Double.self, forKey: AnyKey("money"))
        currency = try? c.decodeIfPresent(String.self, forKey: AnyKey("currency"))
        orders = c.v("orders", [ProxyOrder]())
        errors = c.strList("errors")
    }

    /// After a fetch where some API failed: keeps the last good figures for what's missing (so the line doesn't go blank
    /// and an alert doesn't fire twice), with this fetch's time and errors.
    public func keepingLastGood(_ old: Balance?) -> Balance {
        guard let old, !errors.isEmpty else { return self }
        var b = self
        b.trafficLeftBytes = trafficLeftBytes ?? old.trafficLeftBytes
        b.trafficTotalBytes = trafficTotalBytes ?? old.trafficTotalBytes
        b.money = money ?? old.money
        b.currency = currency ?? old.currency
        if b.orders.isEmpty { b.orders = old.orders }
        return b
    }

    /// Soonest known expiry of the orders of `type` (0 = none).
    public func soonestExpiry(_ type: ProxyType) -> Int64 {
        orders.filter { $0.type == type && $0.expiresAt > 0 }.map(\.expiresAt).min() ?? 0
    }

    /// One line for Home and the Providers page: "32.6 GB left · ISP until 20 Apr".
    public func summary(now: Int64 = nowMs()) -> String {
        var parts: [String] = []
        if let t = trafficLeftBytes { parts.append("\(Providers.formatGB(t)) left") }
        if let m = money { parts.append(String(format: "%.2f %@", m, currency ?? "")) }
        for t in [ProxyType.ISP, .MOBILE] {
            let e = soonestExpiry(t)
            if e > 0 { parts.append("\(t.shortLabel) \(Providers.describeExpiry(e, now: now))") }
        }
        if parts.isEmpty, let e = errors.first { return e }
        return parts.joined(separator: " · ")
    }
}

/// A low-balance condition. `key` identifies it, so it's notified once per crossing.
public struct BalanceAlert: Equatable, Sendable {
    public var key: String
    public var title: String
    public var body: String
    public init(key: String, title: String, body: String) { self.key = key; self.title = title; self.body = body }
}

// MARK: - parsing

public enum Providers {
    public static let ipRoyalMeURL = "https://resi-api.iproyal.com/v1/me"
    /// IPRoyal's ISP orders (product 9 = ISP; the API requires product_id and page although its docs say optional).
    public static let ipRoyalOrdersURL = "https://apid.iproyal.com/v1/reseller/orders?product_id=9&page=1&per_page=100&status=confirmed"
    public static let mobileProxyURL = "https://mpsapi.com/api.html"
    public static let geonodeUsageURL = "https://monitor.geonode.com/monitor-light/proxies"
    /// Polling period for balances (app and tunnel).
    public static let balanceMaxAgeMs: Int64 = 1_800_000
    /// After a failed fetch.
    public static let balanceRetryMs: Int64 = 120_000
    /// Alert when less than this share of the traffic bought is left.
    static let lowTrafficPercent: Int64 = 5

    typealias O = [String: Any]

    static func json(_ body: String) throws -> Any {
        guard let v = try? JSONSerialization.jsonObject(with: Data(body.utf8), options: [.fragmentsAllowed]) else {
            throw UserError("Unexpected answer from the provider")
        }
        return v
    }

    /// String value of a field that may be a string or a number.
    static func str(_ o: O?, _ k: String) -> String {
        if let x = o?[k] as? String { return x }
        if let n = o?[k] as? NSNumber { return n.stringValue }
        return ""
    }

    /// Integer value of a field that may be a number or a numeric string.
    static func int(_ o: O?, _ k: String) -> Int {
        if let n = o?[k] as? NSNumber { return Int(clamping: clamp(n.doubleValue)) }
        let s = str(o, k).trimmingCharacters(in: .whitespaces)
        return Int(s) ?? Int(clamping: clamp(Double(s) ?? 0))
    }

    /// A number from the network as an Int64 that can't trap: `Int64(1e300)` would kill the tunnel. Clamped; NaN → 0.
    public static func clamp(_ d: Double) -> Int64 {
        if d.isNaN { return 0 }
        if d >= 9.2e18 { return Int64.max }
        if d <= -9.2e18 { return Int64.min }
        return Int64(d)
    }

    static func double(_ v: Any?) -> Double? {
        if let n = v as? NSNumber { return n.doubleValue }
        if let s = v as? String { return Double(s.trimmingCharacters(in: .whitespaces)) }
        return nil
    }

    /// `YYYY-MM-DD HH:MM:SS` at the given UTC offset (IPRoyal: UTC, mobileproxy.space: UTC+3) → epoch ms; 0 if unparseable.
    public static func parseDate(_ s: String, utcOffsetSeconds: Int) -> Int64 {
        let t = s.trimmingCharacters(in: .whitespaces)
        guard !t.isEmpty else { return 0 }
        let f = DateFormatter()
        f.locale = Foundation.Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(secondsFromGMT: utcOffsetSeconds)
        for fmt in ["yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd'T'HH:mm:ss", "yyyy-MM-dd"] {
            f.dateFormat = fmt
            if let d = f.date(from: t) { return clamp((d.timeIntervalSince1970 * 1000).rounded()) }
        }
        let iso = ISO8601DateFormatter()
        if let d = iso.date(from: t) { return clamp((d.timeIntervalSince1970 * 1000).rounded()) }
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = iso.date(from: t) { return clamp((d.timeIntervalSince1970 * 1000).rounded()) }
        return 0
    }

    // MARK: pasted lists

    /// One proxy per line: `host:port:user:pass`, `user:pass@host:port`, `socks5://` / `http://user:pass@host:port`;
    /// an `http(s)://` URL after whitespace is the change-IP link. A plain port is HTTP unless the scheme says SOCKS5;
    /// IPRoyal ISP fills in the other port (HTTP 12323 ↔ SOCKS5 12324). Blank lines, `#` comments and lines that aren't
    /// proxies are skipped; duplicates (same host, ports and username) are merged.
    /// A CSV row from a dashboard export (`host,port,user,pass[,link]`, `,` `;` or tab, quotes stripped) as a
    /// `host:port:user:pass [link]` line; any other line is returned as it is (a header row then isn't a proxy).
    public static func csvToLine(_ line: String) -> String {
        let seps: Set<Character> = [",", ";", "\t"]
        guard line.contains(where: { ch in seps.contains(ch) }) else { return line }
        let f: [String] = line.split(omittingEmptySubsequences: false, whereSeparator: { ch in seps.contains(ch) }).map { part in
            var x = String(part).trimmingCharacters(in: .whitespaces)
            if x.count >= 2, x.hasPrefix("\""), x.hasSuffix("\"") { x = String(x.dropFirst().dropLast()) }
            return x.trimmingCharacters(in: .whitespaces)
        }
        guard f.count >= 4, !f[1].isEmpty, f[1].allSatisfy({ ch in ch.isASCII && ch.isNumber }) else { return line }
        let link = f.dropFirst(4).first { x in x.lowercased().hasPrefix("http://") || x.lowercased().hasPrefix("https://") }
        return "\(f[0]):\(f[1]):\(f[2]):\(f[3])" + (link.map { l in " " + l } ?? "")
    }

    public static func parseProxyList(_ text: String, provider: Provider, type: ProxyType) -> [StaticProxy] {
        var out: [StaticProxy] = []
        for raw in text.components(separatedBy: .newlines) {
            let line = csvToLine(raw.trimmingCharacters(in: .whitespaces))
            if line.isEmpty || line.hasPrefix("#") { continue }
            let tokens = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard let first = tokens.first, let pl = Presets.parseProxyLine(first), let host = pl.host, !host.isEmpty,
                  let port = pl.port, port > 0, port < 65536 else { continue }
            let rotate = tokens.dropFirst().first { t in
                let l = t.lowercased()
                return l.hasPrefix("http://") || l.hasPrefix("https://")
            } ?? ""
            var p = StaticProxy(type: type, host: host, username: pl.username, password: pl.password, rotateUrl: rotate)
            if pl.protocol == .SOCKS5 { p.socksPort = port } else { p.httpPort = port }
            if provider == .IPROYAL && type == .ISP && (port == 12323 || port == 12324) {
                p.httpPort = 12323
                p.socksPort = 12324
            }
            if let i = out.firstIndex(where: { $0.sameEndpoint(p) }) {
                if out[i].rotateUrl.isEmpty { out[i].rotateUrl = p.rotateUrl }
            } else {
                out.append(p)
            }
        }
        return out
    }

    /// Adds pasted proxies to a list: an entry with the same endpoint is updated (password, link), others appended.
    public static func addProxies(_ existing: [StaticProxy], _ added: [StaticProxy]) -> [StaticProxy] {
        var out = existing
        for p in added {
            if let i = out.firstIndex(where: { $0.type == p.type && $0.sameEndpoint(p) }) {
                out[i].password = p.password
                if !p.rotateUrl.isEmpty { out[i].rotateUrl = p.rotateUrl }
            } else {
                out.append(p)
            }
        }
        return out
    }

    /// A refresh from the provider: entries with a `remoteId` are updated (keeping their local id, so the selection
    /// survives) or removed when the provider no longer lists them; new ones are added; hand-added entries stay
    /// (one with the same endpoint as a new remote entry becomes that entry).
    public static func mergeRemote(_ existing: [StaticProxy], remote: [StaticProxy], type: ProxyType) -> [StaticProxy] {
        var out: [StaticProxy] = []
        var used = Set<String>()
        for e in existing {
            guard e.type == type, !e.remoteId.isEmpty else { out.append(e); continue }
            if let r = remote.first(where: { $0.remoteId == e.remoteId }), !used.contains(r.remoteId) {
                var u = r
                u.id = e.id
                if u.country.isEmpty { u.country = e.country }
                out.append(u)
                used.insert(r.remoteId)
            }
        }
        for r in remote where !used.contains(r.remoteId) {
            used.insert(r.remoteId)
            if let i = out.firstIndex(where: { $0.type == type && $0.remoteId.isEmpty && $0.sameEndpoint(r) }) {
                var u = r
                u.id = out[i].id
                if u.country.isEmpty { u.country = out[i].country }
                out[i] = u
            } else {
                out.append(r)
            }
        }
        return out
    }

    // MARK: IPRoyal

    /// `GET /v1/me` → `available_traffic` (GB, float) as bytes.
    public static func ipRoyalTrafficLeft(_ body: String) throws -> Int64 {
        guard let o = try json(body) as? O, let gb = double(o["available_traffic"]), gb.isFinite else {
            throw UserError("IPRoyal didn't report the traffic left")
        }
        return clamp((gb * 1e9).rounded())
    }

    /// `GET /v1/reseller/orders` → each order's type (product name with "mobile"/"4g" = mobile, else ISP), expiry (UTC)
    /// and the hosts of its proxies.
    public static func ipRoyalOrders(_ body: String) throws -> [ProxyOrder] {
        let root = try json(body)
        let list: [Any]
        if let o = root as? O { list = o["data"] as? [Any] ?? [] } else { list = root as? [Any] ?? [] }
        return list.compactMap { $0 as? O }.map { (o: O) -> ProxyOrder in
            let product = str(o, "product_name").lowercased()
            let type: ProxyType = product.contains("mobile") || product.contains("4g") ? .MOBILE : .ISP
            var hosts: [String] = []
            for p in ((o["proxy_data"] as? O)?["proxies"] as? [Any]) ?? [] {
                var h = ""
                if let s = p as? String {
                    h = String(s.trimmingCharacters(in: .whitespaces).split(separator: ":", omittingEmptySubsequences: false).first ?? "")
                } else if let po = p as? O {
                    h = str(po, "ip").isEmpty ? str(po, "host") : str(po, "ip")
                }
                h = h.trimmingCharacters(in: .whitespaces)
                if !h.isEmpty && !hosts.contains(h) { hosts.append(h) }
            }
            return ProxyOrder(id: str(o, "id"), type: type, expiresAt: parseDate(str(o, "expire_date"), utcOffsetSeconds: 0),
                              hosts: hosts, location: str(o, "location"))
        }
    }

    /// A proxy gets the expiry of its order: matched by the provider's id when it came from the API (mobileproxy.space
    /// proxies can share a hostname), otherwise by host (IPRoyal orders list their IPs).
    public static func applyOrderExpiries(_ proxies: [StaticProxy], _ orders: [ProxyOrder]) -> [StaticProxy] {
        proxies.map { (p: StaticProxy) -> StaticProxy in
            var x = p
            let host = p.host.trimmingCharacters(in: .whitespaces).lowercased()
            let byId = p.remoteId.isEmpty ? nil : orders.first { o in o.expiresAt > 0 && o.hosts.isEmpty && o.id == p.remoteId }
            let byHost = orders.first { o in o.expiresAt > 0 && o.hosts.contains { h in h.lowercased() == host } }
            if let o = byId ?? byHost { x.expiresAt = o.expiresAt }
            return x
        }
    }

    // MARK: mobileproxy.space

    /// Errors come back as HTTP 200 with `{"status":"err","message":…}`.
    public static func mobileProxyError(_ body: String) -> String? {
        guard let o = (try? json(body)) as? O, str(o, "status").lowercased() == "err" else { return nil }
        let m = str(o, "message")
        return m.isEmpty ? "mobileproxy.space returned an error" : m
    }

    /// `command=get_my_proxy` → MOBILE proxies with `remoteId` = `proxy_id`. Expiry is UTC+3; numbers may be strings.
    public static func mobileProxyList(_ body: String) throws -> [StaticProxy] {
        if let e = mobileProxyError(body) { throw UserError(e) }
        let root = try json(body)
        let items: [O]
        if let a = root as? [Any] {
            items = a.compactMap { $0 as? O }
        } else if let o = root as? O {
            items = o.keys.sorted().compactMap { o[$0] as? O }.filter { $0["proxy_id"] != nil }
        } else {
            items = []
        }
        return items.map { (o: O) -> StaticProxy in
            let host = str(o, "proxy_hostname").trimmingCharacters(in: .whitespaces)
            let comment = str(o, "proxy_comment").trimmingCharacters(in: .whitespaces)
            let name = comment.isEmpty
                ? [str(o, "proxy_geo"), str(o, "proxy_operator")].map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }.joined(separator: " · ")
                : comment
            return StaticProxy(type: .MOBILE, name: name, host: host.isEmpty ? str(o, "proxy_host_ip").trimmingCharacters(in: .whitespaces) : host,
                               httpPort: int(o, "proxy_http_port"), socksPort: int(o, "proxy_socks5_port"),
                               username: str(o, "proxy_login"), password: str(o, "proxy_pass"),
                               rotateUrl: str(o, "proxy_change_ip_url").trimmingCharacters(in: .whitespaces),
                               expiresAt: parseDate(str(o, "proxy_exp"), utcOffsetSeconds: 3 * 3600), remoteId: str(o, "proxy_id"))
        }
    }

    /// `command=get_balance` → `{"status":"ok","balance":1500.00}` (RUB).
    public static func mobileProxyBalance(_ body: String) throws -> Double {
        if let e = mobileProxyError(body) { throw UserError(e) }
        guard let o = try json(body) as? O, let b = double(o["balance"]) else { throw UserError("mobileproxy.space didn't report a balance") }
        return b
    }

    /// The change-IP link: mobileproxy.space's answers JSON with `format=json`. Nil without a link.
    public static func rotateRequest(_ p: StaticProxy) -> HTTPRequest? {
        var url = p.rotateUrl.trimmingCharacters(in: .whitespaces)
        guard url.lowercased().hasPrefix("http://") || url.lowercased().hasPrefix("https://") else { return nil }
        // The parsed host, not a substring (a pasted link chooses where it points; it only gets a GET, never a token).
        guard let host = URLComponents(string: url)?.host?.lowercased(), !host.isEmpty else { return nil }
        if host == "changeip.mobileproxy.space" && !url.contains("format=") {
            url += (url.contains("?") ? "&" : "?") + "format=json"
        }
        return HTTPRequest(url: url, headers: ["Accept": "application/json"])
    }

    // MARK: Geonode

    /// `GET /monitor-light/proxies` → `data.bandwidth.data`: traffic left and bought (bytes); left = bought (`totalBandwidthInGB`,
    /// GB = 1e9) minus used (`default`, bytes).
    public static func geonodeTraffic(_ body: String) throws -> (left: Int64, total: Int64) {
        let o = try json(body) as? O
        let d = ((o?["data"] as? O)?["bandwidth"] as? O)?["data"] as? O
        guard let used = double(d?["default"]), let totalGb = double(d?["totalBandwidthInGB"]), used.isFinite, totalGb.isFinite else { throw UserError("Geonode didn't report the traffic left") }
        return (max(0, clamp((totalGb * 1e9 - used).rounded())), clamp((totalGb * 1e9).rounded()))
    }

    // MARK: alerts

    public static func formatGB(_ bytes: Int64) -> String {
        let gb = Double(bytes) / 1e9
        if gb >= 100 { return String(format: "%.0f GB", gb) }
        if gb >= 1 { return String(format: "%.1f GB", gb) }
        return String(format: "%.0f MB", Double(bytes) / 1e6)
    }

    /// "until 20 Apr 2026", "expires in 2 days", "expired".
    public static func describeExpiry(_ at: Int64, now: Int64 = nowMs()) -> String {
        let left = at - now
        if left <= 0 { return "expired" }
        if left < 86_400_000 { return "expires in \(max(1, Int(left / 3_600_000))) h" }
        if left < 7 * 86_400_000 { let d = Int(left / 86_400_000); return "expires in \(d) day\(d == 1 ? "" : "s")" }
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .none
        return "until " + f.string(from: Date(timeIntervalSince1970: TimeInterval(at) / 1000))
    }

    /// What to do when a static proxy's expiry (0 = unknown) is missing for lack of IPRoyal's Main API token; nil otherwise.
    public static func expiryHint(_ a: Account, type: ProxyType = .ISP, expiresAt: Int64) -> String? {
        guard a.provider == .IPROYAL, type == .ISP, expiresAt <= 0, a.apiToken2.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
        return "Expiry unknown: add the Main API token in Settings → Providers → IPRoyal"
    }

    /// Low-balance conditions right now: residential traffic below `lowTrafficMb` or 5% of the traffic
    /// bought (only the lowest limit crossed, so passing both at once is one notification), ISP / mobile proxies (or orders)
    /// expiring within `lowDays`. mobileproxy.space's money balance has no threshold.
    public static func dueAlerts(settings s: AppSettings, accounts: [Account], balances: [String: Balance], now: Int64) -> [BalanceAlert] {
        guard s.balanceAlerts else { return [] }
        var out: [BalanceAlert] = []
        let lowBytes = Int64(min(max(0, s.lowTrafficMb), 1 << 30)) * 1_048_576
        let horizon = now + Int64(min(max(0, s.lowDays), 36_500)) * 86_400_000
        for a in accounts {
            let p = a.provider
            let b = balances[p.rawValue]
            if let left = b?.trafficLeftBytes {
                let total = b?.trafficTotalBytes ?? 0
                let pct = total / 100 * lowTrafficPercent
                if left < pct && !(left < lowBytes && lowBytes <= pct) {
                    out.append(BalanceAlert(key: "\(p.rawValue)|traffic5", title: "\(p.label): less than \(lowTrafficPercent)% traffic left",
                                            body: "\(formatGB(max(0, left))) of \(formatGB(total)) left."))
                } else if left < lowBytes {
                    out.append(BalanceAlert(key: "\(p.rawValue)|traffic", title: "\(p.label): traffic running low",
                                            body: "\(formatGB(max(0, left))) of residential traffic left."))
                }
            }
            let proxies = b.map { applyOrderExpiries(a.proxies, $0.orders) } ?? a.proxies
            // Proxies of one order expire together: one alert for them.
            var seen: [(type: ProxyType, at: Int64)] = []
            for x in proxies where x.expiresAt > 0 && x.expiresAt < horizon {
                if seen.contains(where: { $0.type == x.type && $0.at == x.expiresAt }) { continue }
                seen.append((x.type, x.expiresAt))
                let n = proxies.filter { $0.type == x.type && $0.expiresAt == x.expiresAt }.count
                let state = x.expiresAt <= now ? "expired" : "expiring"
                out.append(BalanceAlert(key: "\(p.rawValue)|proxy|\(x.id)",
                                        title: "\(p.label): \(x.type.shortLabel) \(n == 1 ? "proxy" : "proxies") \(state)",
                                        body: n == 1 ? "\(x.label) \(describeExpiry(x.expiresAt, now: now)). Renew it with \(p.label)."
                                            : "The order with \(n) of your proxies \(describeExpiry(x.expiresAt, now: now)). Renew it with \(p.label)."))
            }
            // Orders of a type none of the account's proxies carries an expiry for.
            for t in [ProxyType.ISP, .MOBILE] where !proxies.contains(where: { $0.type == t && $0.expiresAt > 0 }) {
                let e = b?.soonestExpiry(t) ?? 0
                if e > 0 && e < horizon {
                    out.append(BalanceAlert(key: "\(p.rawValue)|order|\(t.rawValue)", title: "\(p.label): \(t.shortLabel) plan \(e <= now ? "expired" : "expiring")",
                                            body: "Your \(t.shortLabel) proxies \(describeExpiry(e, now: now)). Renew them with \(p.label)."))
                }
            }
        }
        return out
    }

    /// Once per crossing: alerts not notified yet, and the new set of notified keys (keys no longer due are dropped,
    /// so they fire again when the value goes low again).
    public static func alertsToSend(_ due: [BalanceAlert], fired: Set<String>) -> (send: [BalanceAlert], fired: Set<String>) {
        (due.filter { !fired.contains($0.key) }, Set(due.map(\.key)))
    }
}

// MARK: - HTTP

/// Spaces identical requests (mobileproxy.space allows the same request at most every 5 s).
actor RequestSpacing {
    static let shared = RequestSpacing()
    private var next: [String: Date] = [:]

    func wait(_ key: String, gap: TimeInterval) async {
        let now = Date()
        let at = max(now, next[key] ?? now)
        next[key] = at.addingTimeInterval(gap)
        let d = at.timeIntervalSince(now)
        if d > 0 { try? await Task.sleep(nanoseconds: UInt64(d * 1_000_000_000)) }
    }
}

/// Provider API calls through the given fetcher (the app: URLSession; the tunnel: the Go bridge, direct).
public struct ProviderClient: Sendable {
    let fetch: Fetcher
    public init(fetch: @escaping Fetcher) { self.fetch = fetch }

    func get(_ req: HTTPRequest, _ who: String) async throws -> String {
        let r = try await fetch(req)
        if r.status == 401 || r.status == 403 { throw UserError("\(who) rejected the API credentials") }
        guard r.ok else { throw UserError("\(who): HTTP \(r.status)") }
        return r.body
    }

    func mobileProxy(_ command: String, _ token: String) async throws -> String {
        await RequestSpacing.shared.wait(command, gap: 5)
        let req = HTTPRequest(url: "\(Providers.mobileProxyURL)?command=\(command)",
                              headers: ["Authorization": "Bearer \(token.trimmingCharacters(in: .whitespaces))", "Accept": "application/json"])
        let body = try await get(req, "mobileproxy.space")
        if let e = Providers.mobileProxyError(body) { throw UserError("mobileproxy.space: \(e)") }
        return body
    }

    /// mobileproxy.space's proxies (`get_my_proxy`).
    public func mobileProxies(_ a: Account) async throws -> [StaticProxy] {
        try Providers.mobileProxyList(try await mobileProxy("get_my_proxy", a.apiToken))
    }

    /// Everything the account's API credentials can tell; nil when it has none.
    public func balance(_ a: Account) async -> Balance? {
        guard a.hasBalanceApi else { return nil }
        var b = Balance(provider: a.provider, fetchedAt: nowMs())
        let trim = { (s: String) in s.trimmingCharacters(in: .whitespaces) }
        switch a.provider {
        case .IPROYAL:
            if !trim(a.apiToken).isEmpty {
                do {
                    let req = HTTPRequest(url: Providers.ipRoyalMeURL, headers: ["Authorization": "Bearer \(trim(a.apiToken))", "Accept": "application/json"])
                    b.trafficLeftBytes = try Providers.ipRoyalTrafficLeft(try await get(req, "IPRoyal (residential API token)"))
                } catch {
                    b.errors.append("Residential: \(error.localizedDescription)")
                }
            }
            if !trim(a.apiToken2).isEmpty {
                do {
                    let req = HTTPRequest(url: Providers.ipRoyalOrdersURL, headers: ["X-Access-Token": trim(a.apiToken2), "Accept": "application/json"])
                    b.orders = try Providers.ipRoyalOrders(try await get(req, "IPRoyal (main API token)"))
                } catch {
                    b.errors.append("Orders: \(error.localizedDescription)")
                }
            }
        case .GEONODE:
            let (u, p) = Locations.geonodeAuth(a) ?? ("", "")
            do {
                let req = HTTPRequest(url: Providers.geonodeUsageURL,
                                      headers: ["Authorization": "Basic \(Data("\(u):\(p)".utf8).base64EncodedString())", "Accept": "application/json"])
                let t = try Providers.geonodeTraffic(try await get(req, "Geonode"))
                b.trafficLeftBytes = t.left
                b.trafficTotalBytes = t.total
            } catch {
                b.errors.append(error.localizedDescription)
            }
        case .MOBILEPROXY:
            do {
                b.money = try Providers.mobileProxyBalance(try await mobileProxy("get_balance", a.apiToken))
                b.currency = "RUB"
            } catch {
                b.errors.append(error.localizedDescription)
            }
            do {
                b.orders = try await mobileProxies(a).map {
                    // Matched by remoteId (no hosts): several proxies can share a hostname.
                    ProxyOrder(id: $0.remoteId, type: .MOBILE, expiresAt: $0.expiresAt, hosts: [], location: $0.name)
                }
            } catch {
                b.errors.append(error.localizedDescription)
            }
        case .GENERIC:
            return nil
        }
        return b
    }
}
