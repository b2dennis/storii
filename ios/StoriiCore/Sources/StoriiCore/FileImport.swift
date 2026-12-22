import Foundation

/// Files exported by another password manager: Bitwarden's JSON, 1Password's .1pux (or its export.data), and password
/// CSVs (Google, Chrome, Edge, Firefox, Safari, Bitwarden, 1Password). As internal/importer in Go; shared cases in
/// testdata/import.
public enum FileImport {
    private typealias Obj = [String: Any]

    /// Reads a file, whichever of the known exports it is.
    public static func parse(_ data: Data) throws -> Import.Parsed {
        if let raw = try Zip.isZip(data) ? Zip.entry("export.data", in: data) : data {
            let root = object(raw)
            if let accounts = root?["accounts"] as? [Any], (accounts.first as? Obj)?["vaults"] != nil { return onePassword(root!) }
            if let root, root["encrypted"] is Bool { return try bitwarden(root) }
            if !Zip.isZip(data), root == nil, let text = String(data: unmarked(raw), encoding: .utf8), !text.contains("\0") { return try csv(text) }
        }
        throw Import.NotAnExport(message: "storii doesn't know this file. It imports Bitwarden's .json, 1Password's .1pux and password .csv files.")
    }

    private static func unmarked(_ d: Data) -> Data { d.starts(with: [0xEF, 0xBB, 0xBF]) ? Data(d.dropFirst(3)) : d }
    private static func object(_ d: Data) -> Obj? { (try? JSONSerialization.jsonObject(with: unmarked(d))) as? Obj }
    private static func arr(_ v: Any?) -> [Obj] { (v as? [Any] ?? []).compactMap { $0 as? Obj } }
    private static func trim(_ s: String) -> String { s.trimmingCharacters(in: .whitespacesAndNewlines) }

    /// A string, or a number written as one (1Password's monthYear: 202703).
    private static func s(_ o: Obj?, _ k: String) -> String {
        switch o?[k] {
        case let v as String: return v
        case let v as Int: return String(v)
        case let v as NSNumber: return v.stringValue
        default: return ""
        }
    }

    // MARK: Bitwarden

    private static func bitwarden(_ root: Obj) throws -> Import.Parsed {
        if root["encrypted"] as? Bool == true {
            throw Import.NotAnExport(message: "This Bitwarden export is encrypted: export again with the file format \".json\", not \".json (Encrypted)\".")
        }
        var p = Import.Parsed()
        for it in arr(root["items"]) {
            let name = s(it, "name"), note = trim(s(it, "notes"))
            switch s(it, "type") {
            case "1":
                guard let l = it["login"] as? Obj else { continue }
                let url = trim(s(arr(l["uris"]).first, "uri")), user = s(l, "username"), pw = s(l, "password")
                if !pw.isEmpty { p.logins.append(Import.Login(name: trim(name), url: url, username: trim(user), password: pw, note: note)) }
                addCode(&p, trim(s(l, "totp")), name: name, user: user, url: url)
                for f in arr(l["fido2Credentials"]) {
                    do {
                        let alg = s(f, "keyAlgorithm"), curve = s(f, "keyCurve"), rp = s(f, "rpId")
                        guard alg.uppercased() == "ECDSA", curve.uppercased() == "P-256" else { throw StoriiError("unsupported key type \(alg) \(curve)") }
                        var fields = try Import.passkey(credentialId: s(f, "credentialId"), key: s(f, "keyValue"), userHandle: s(f, "userHandle"))
                        if rp.isEmpty { throw StoriiError("no website") }
                        fields["rp_id"] = rp.lowercased()
                        fields["user_name"] = s(f, "userName")
                        fields["user_display_name"] = s(f, "userDisplayName")
                        let rpName = s(f, "rpName")
                        p.passkeys.append(Import.PasskeyRow(name: rpName.isEmpty ? rp : rpName, fields: fields))
                    } catch {
                        p.failed.append("\(name) (passkey: \(error.localizedDescription))")
                    }
                }
            case "2": addNote(&p, name, note)
            case "3":
                guard let c = it["card"] as? Obj else { continue }
                let m = s(c, "expMonth"), y = s(c, "expYear")
                p.cards.append(Import.CardRow(name: trim(name), cardholder: trim(s(c, "cardholderName")), number: Card.digits(s(c, "number")),
                                              expiry: m.isEmpty || y.isEmpty ? "" : Card.normalizeExpiry("\(m)/\(y)"), cvc: trim(s(c, "code")), note: note))
            default: break // identities and SSH keys
            }
        }
        return p
    }

    /// A login's 2FA field: an otpauth:// URI or a bare base32 secret (Steam codes aren't supported).
    private static func addCode(_ p: inout Import.Parsed, _ code: String, name: String, user: String, url: String) {
        if code.isEmpty { return }
        do {
            let t: TOTP
            if code.lowercased().hasPrefix("otpauth://") {
                t = try TOTP(uri: code)
            } else if code.contains("://") {
                throw StoriiError("unsupported kind")
            } else {
                t = try TOTP(fields: ["secret": code, "issuer": name, "account": user])
            }
            let n = [t.issuer, trim(name), t.account].first { !$0.isEmpty } ?? "2FA code"
            p.codes.append(Import.Code(name: n, totp: t, url: url))
        } catch {
            p.failed.append("\(name) (2FA code: \(error.localizedDescription))")
        }
    }

    /// A secure note, unless it has neither a name nor text.
    private static func addNote(_ p: inout Import.Parsed, _ name: String, _ text: String) {
        let n = trim(name), t = trim(text)
        if !n.isEmpty || !t.isEmpty { p.notes.append(Import.NoteRow(name: n.isEmpty ? "Note" : n, text: t)) }
    }

    // MARK: 1Password

    private static func onePassword(_ root: Obj) -> Import.Parsed {
        var p = Import.Parsed()
        for it in arr(root["accounts"]).flatMap({ arr($0["vaults"]) }).flatMap({ arr($0["items"]) }) where s(it, "state") != "archived" {
            let overview = it["overview"] as? Obj, details = it["details"] as? Obj
            let name = trim(s(overview, "title")), note = trim(s(details, "notesPlain"))
            var url = trim(s(overview, "url"))
            if url.isEmpty { url = trim(s(arr(overview?["urls"]).first, "url")) }
            let fields = arr(details?["sections"]).flatMap { arr($0["fields"]) }
            func value(_ id: String, _ kind: String) -> String { trim(s(fields.first { s($0, "id") == id }?["value"] as? Obj, kind)) }
            switch s(it, "categoryUuid") {
            case "001", "005": // login, password
                var user = "", pw = s(details, "password")
                for f in arr(details?["loginFields"]) {
                    switch s(f, "designation") {
                    case "username": user = trim(s(f, "value"))
                    case "password": pw = s(f, "value")
                    default: break
                    }
                }
                if !pw.isEmpty { p.logins.append(Import.Login(name: name, url: url, username: user, password: pw, note: note)) }
                for f in fields { addCode(&p, trim(s(f["value"] as? Obj, "totp")), name: name, user: user, url: url) }
            case "003": addNote(&p, name, note)
            case "002":
                // monthYear is YYYYMM, e.g. 202703.
                let my = value("expiry", "monthYear"), cvc = value("cvv", "concealed")
                p.cards.append(Import.CardRow(name: name, cardholder: value("cardholder", "string"),
                                              number: Card.digits(value("ccnum", "creditCardNumber")),
                                              expiry: my.count == 6 ? Card.normalizeExpiry("\(my.suffix(2))/\(my.dropFirst(2).prefix(2))") : "",
                                              cvc: cvc.isEmpty ? value("cvv", "string") : cvc, note: note))
            default: break
            }
        }
        return p
    }

    // MARK: CSV

    /// Column names per field, as the supported exports spell them (lowercased).
    private static let columns: [String: Set<String>] = [
        "name": ["name", "title"], "url": ["url", "login_uri", "website", "web site"],
        "username": ["username", "login_username", "login"], "password": ["password", "login_password"], "note": ["note", "notes", "extra"],
    ]

    /// The header row decides which column is which.
    private static func csv(_ text: String) throws -> Import.Parsed {
        let rows = records(text)
        var index: [String: Int] = [:]
        for (i, h) in (rows.first ?? []).enumerated() {
            let h = trim(h).lowercased()
            for (field, names) in columns where index[field] == nil && names.contains(h) { index[field] = i }
        }
        guard index["password"] != nil else {
            throw Import.NotAnExport(message: "This doesn't look like a password export: it has no password column.")
        }
        var p = Import.Parsed()
        for r in rows.dropFirst() {
            func get(_ f: String) -> String { index[f].flatMap { $0 < r.count ? r[$0] : nil } ?? "" }
            p.logins.append(Import.Login(name: trim(get("name")), url: trim(get("url")), username: trim(get("username")),
                                         password: get("password"), note: trim(get("note"))))
        }
        return p
    }

    /// CSV records (RFC 4180): quoted fields may hold commas, line breaks and doubled quotes. Blank lines are left out.
    static func records(_ text: String) -> [[String]] {
        var out: [[String]] = [], row: [String] = [], field = String.UnicodeScalarView(), quoted = false, started = false
        func end() { row.append(String(field)); field = .init(); started = false }
        func endRow() { end(); if row != [""] { out.append(row) }; row = [] }
        let u = Array(text.unicodeScalars)
        var i = 0
        while i < u.count {
            let c = u[i]
            if quoted {
                if c == "\r", i + 1 < u.count, u[i + 1] == "\n" { i += 1; continue } // a line break becomes \n, as in Go's reader
                if c != "\"" { field.append(c) } else if i + 1 < u.count, u[i + 1] == "\"" { field.append(c); i += 1 } else { quoted = false }
            } else if c == "\"", !started {
                quoted = true
                started = true
            } else if c == "," {
                end()
            } else if c == "\n" || c == "\r" {
                if c == "\r", i + 1 < u.count, u[i + 1] == "\n" { i += 1 }
                endRow()
            } else {
                field.append(c)
                started = true
            }
            i += 1
        }
        if started || !field.isEmpty || !row.isEmpty { endRow() }
        return out
    }
}
