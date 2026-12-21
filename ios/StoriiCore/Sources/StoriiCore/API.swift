import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public struct APIError: LocalizedError, Sendable {
    public let status: Int
    public let message: String
    public var unauthorized: Bool { status == 401 }
    public var errorDescription: String? { message }
}

public struct Account: Codable, Sendable {
    public var username: String
    public var kdf: KDF
    public var wrappedKey: String
    public var revision: Int64
    public var publicKey: String = ""
    public var sealedPrivateKey: String = ""

    enum CodingKeys: String, CodingKey {
        case username, kdf, revision
        case wrappedKey = "wrapped_key", publicKey = "public_key", sealedPrivateKey = "sealed_private_key"
    }

    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        username = try c.decode(String.self, forKey: .username)
        kdf = try c.decode(KDF.self, forKey: .kdf)
        wrappedKey = try c.decode(String.self, forKey: .wrappedKey)
        revision = try c.decodeIfPresent(Int64.self, forKey: .revision) ?? 0
        publicKey = try c.decodeIfPresent(String.self, forKey: .publicKey) ?? ""
        sealedPrivateKey = try c.decodeIfPresent(String.self, forKey: .sealedPrivateKey) ?? ""
    }
}

public struct ShareMember: Codable, Equatable, Sendable {
    public var username: String
    public var publicKey: String
    public var owner: Bool

    public init(username: String, publicKey: String = "", owner: Bool = false) {
        self.username = username
        self.publicKey = publicKey
        self.owner = owner
    }

    enum CodingKeys: String, CodingKey {
        case username, owner
        case publicKey = "public_key"
    }

    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        username = try c.decode(String.self, forKey: .username)
        publicKey = try c.decodeIfPresent(String.self, forKey: .publicKey) ?? ""
        owner = try c.decodeIfPresent(Bool.self, forKey: .owner) ?? false
    }
}

/// A share as the server lists it; meta and the wrapped key are encrypted.
public struct RemoteShare: Codable, Sendable {
    public var id: String
    public var owner: String
    public var meta: String
    public var wrappedKey: String
    public var members: [ShareMember]
    public var revision: Int64
    /// The key generation; it goes up when the owner gives the share a new key.
    public var epoch: Int

    enum CodingKeys: String, CodingKey {
        case id, owner, meta, members, revision, epoch
        case wrappedKey = "wrapped_key"
    }

    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        owner = try c.decode(String.self, forKey: .owner)
        meta = try c.decode(String.self, forKey: .meta)
        wrappedKey = try c.decode(String.self, forKey: .wrappedKey)
        members = try c.decodeIfPresent([ShareMember].self, forKey: .members) ?? []
        revision = try c.decodeIfPresent(Int64.self, forKey: .revision) ?? 0
        epoch = try c.decodeIfPresent(Int.self, forKey: .epoch) ?? 0
    }
}

/// The body of POST /api/v2/shares/{id}/rekey.
public struct ShareRekey: Encodable, Sendable {
    public var revision: Int64
    public var meta: String
    public var keys: [String: String]
    public var items: [Write]
    public var trash: [Write]
}

public struct UserKey: Codable, Sendable {
    public var username: String
    public var publicKey: String
    enum CodingKeys: String, CodingKey {
        case username
        case publicKey = "public_key"
    }
}

public struct SessionResponse: Codable, Sendable {
    public var token: String
    public var account: Account
}

public struct RemoteItem: Codable, Equatable, Sendable {
    public var id: String
    public var data: String?
    public var deleted: Bool
    public var revision: Int64

    public init(id: String, data: String?, deleted: Bool = false, revision: Int64 = 0) {
        self.id = id
        self.data = data
        self.deleted = deleted
        self.revision = revision
    }

    enum CodingKeys: String, CodingKey { case id, data, deleted, revision }

    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        data = try c.decodeIfPresent(String.self, forKey: .data)
        deleted = try c.decodeIfPresent(Bool.self, forKey: .deleted) ?? false
        revision = try c.decodeIfPresent(Int64.self, forKey: .revision) ?? 0
    }
}

public struct SyncResponse: Codable, Sendable {
    public var revision: Int64
    public var items: [RemoteItem]
}

public struct Write: Codable, Sendable {
    public var id: String
    public var data: String?
    public var delete: Bool

    public init(id: String, data: String? = nil, delete: Bool = false) {
        self.id = id
        self.data = data
        self.delete = delete
    }

    public func encode(to e: Encoder) throws {
        var c = e.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        if let data { try c.encode(data, forKey: .data) }
        if delete { try c.encode(true, forKey: .delete) }
    }
}

/// The storii v2 HTTP API (api/openapi.yaml).
public struct API: Sendable {
    public let baseURL: String
    public var token: String

    public init(_ baseURL: String, token: String = "") {
        var s = baseURL.trimmingCharacters(in: .whitespacesAndNewlines)
        while s.hasSuffix("/") { s.removeLast() }
        self.baseURL = s
        self.token = token
    }

    /// Adds https:// when the user typed only a host.
    public static func normalize(_ server: String) -> String {
        let s = server.trimmingCharacters(in: .whitespacesAndNewlines)
        return s.hasPrefix("http://") || s.hasPrefix("https://") ? s : "https://" + s
    }

    private struct Empty: Codable {}
    private struct ErrorBody: Decodable { let error: String }

    private func call<T: Decodable>(_ method: String, _ path: String, _ body: (any Encodable)? = nil, as: T.Type) async throws -> T {
        guard let url = URL(string: baseURL + path) else { throw StoriiError("Invalid server URL") }
        var req = URLRequest(url: url, timeoutInterval: 60)
        req.httpMethod = method
        if !token.isEmpty { req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONEncoder().encode(body)
        }
        let (data, resp) = try await URLSession.shared.data(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            let msg = (try? JSONDecoder().decode(ErrorBody.self, from: data))?.error ?? "Server answered \(status)"
            throw APIError(status: status, message: msg)
        }
        if T.self == Empty.self { return Empty() as! T }
        return try JSONDecoder().decode(T.self, from: data)
    }

    public func ping() async throws {
        struct Ping: Decodable { let api: String? }
        guard try await call("GET", "/api/v2/ping", as: Ping.self).api == "v2" else {
            throw APIError(status: 0, message: "That is not a storii v2 server.")
        }
    }

    public func prelogin(username: String) async throws -> KDF {
        struct R: Decodable { let kdf: KDF }
        return try await call("POST", "/api/v2/prelogin", ["username": username], as: R.self).kdf
    }

    public func login(username: String, authKey: String, device: String) async throws -> SessionResponse {
        try await call("POST", "/api/v2/login", ["username": username, "auth_key": authKey, "device_name": device], as: SessionResponse.self)
    }

    /// A new master password: the same vault key, wrapped with the new keys. Signs out every other session.
    public func changePassword(currentAuthKey: String, kdf: KDF, authKey: String, wrappedKey: String) async throws -> Account {
        struct Req: Encodable { let current_auth_key: String, kdf: KDF, auth_key: String, wrapped_key: String }
        return try await call("PUT", "/api/v2/account/password",
                              Req(current_auth_key: currentAuthKey, kdf: kdf, auth_key: authKey, wrapped_key: wrappedKey), as: Account.self)
    }

    public func register(username: String, kdf: KDF, authKey: String, wrappedKey: String, device: String) async throws -> SessionResponse {
        struct Req: Encodable {
            let username: String, kdf: KDF, auth_key: String, wrapped_key: String, device_name: String
        }
        return try await call("POST", "/api/v2/register",
                              Req(username: username, kdf: kdf, auth_key: authKey, wrapped_key: wrappedKey, device_name: device),
                              as: SessionResponse.self)
    }

    public func logout() async throws { _ = try await call("POST", "/api/v2/logout", as: Empty.self) }
    public func account() async throws -> Account { try await call("GET", "/api/v2/account", as: Account.self) }
    public func sync(since: Int64) async throws -> SyncResponse { try await call("GET", "/api/v2/sync?since=\(since)", as: SyncResponse.self) }

    public struct TrashItem: Codable, Sendable {
        public let id: String
        public let data: String
        public let deleted_at: String
    }

    /// Deleted items the server still keeps, newest first, and for how many days.
    public func trash() async throws -> (items: [TrashItem], days: Int) {
        struct R: Decodable { let items: [TrashItem]; let days: Int }
        let r = try await call("GET", "/api/v2/trash", as: R.self)
        return (r.items, r.days)
    }

    /// Forgets deleted items for good: `ids`, or all of them when it's empty.
    public func emptyTrash(_ ids: [String]) async throws {
        _ = try await call("DELETE", "/api/v2/trash", ["ids": ids], as: Empty.self)
    }

    public func write(_ writes: [Write]) async throws -> Int64 {
        struct Req: Encodable { let writes: [Write] }
        struct R: Decodable { let revision: Int64 }
        return try await call("POST", "/api/v2/items", Req(writes: writes), as: R.self).revision
    }

    // MARK: sharing

    private static func esc(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-._~"))) ?? s
    }
    private func share(_ id: String) -> String { "/api/v2/shares/" + Self.esc(id) }

    public func shares() async throws -> [RemoteShare] {
        struct R: Decodable { let shares: [RemoteShare]? }
        return try await call("GET", "/api/v2/shares", as: R.self).shares ?? []
    }

    public func setShareKeys(publicKey: String, sealedPrivateKey: String) async throws -> Account {
        try await call("PUT", "/api/v2/account/keys", ["public_key": publicKey, "sealed_private_key": sealedPrivateKey], as: Account.self)
    }

    public func userKey(_ username: String) async throws -> UserKey {
        try await call("GET", "/api/v2/users/\(Self.esc(username))/key", as: UserKey.self)
    }

    public func createShare(id: String, meta: String, wrappedKey: String) async throws {
        _ = try await call("POST", "/api/v2/shares", ["id": id, "meta": meta, "wrapped_key": wrappedKey], as: Empty.self)
    }

    public func renameShare(_ id: String, meta: String) async throws {
        _ = try await call("PUT", share(id), ["meta": meta], as: Empty.self)
    }

    public func deleteShare(_ id: String) async throws { _ = try await call("DELETE", share(id), as: Empty.self) }

    public func addShareMember(_ id: String, username: String, wrappedKey: String) async throws {
        _ = try await call("PUT", share(id) + "/members/" + Self.esc(username), ["wrapped_key": wrappedKey], as: Empty.self)
    }

    public func removeShareMember(_ id: String, username: String) async throws {
        _ = try await call("DELETE", share(id) + "/members/" + Self.esc(username), as: Empty.self)
    }

    public func shareSync(_ id: String, since: Int64) async throws -> SyncResponse {
        try await call("GET", share(id) + "/sync?since=\(since)", as: SyncResponse.self)
    }

    /// Writes items encrypted with the key of generation `epoch`; the server refuses (409) when the share has a newer key.
    public func shareWrite(_ id: String, epoch: Int, _ writes: [Write]) async throws -> Int64 {
        struct Req: Encodable { let writes: [Write]; let epoch: Int }
        struct R: Decodable { let revision: Int64 }
        return try await call("POST", share(id) + "/items", Req(writes: writes, epoch: epoch), as: R.self).revision
    }

    public func shareTrash(_ id: String) async throws -> [TrashItem] {
        struct R: Decodable { let items: [TrashItem] }
        return try await call("GET", share(id) + "/trash", as: R.self).items
    }

    public func emptyShareTrash(_ id: String, _ ids: [String]) async throws {
        _ = try await call("DELETE", share(id) + "/trash", ["ids": ids], as: Empty.self)
    }

    public func rekeyShare(_ id: String, _ rk: ShareRekey) async throws {
        _ = try await call("POST", share(id) + "/rekey", rk, as: Empty.self)
    }
}
