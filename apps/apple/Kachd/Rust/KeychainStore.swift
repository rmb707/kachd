import Foundation
import Security

struct ClientFailure: LocalizedError {
    var message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

enum KeychainStore {
    private static func query(_ origin: String, _ name: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "com.kachd.\(name)",
         kSecAttrAccount as String: origin]
    }

    static func read(_ origin: String, _ name: String) throws -> String? {
        var request = query(origin, name)
        request[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let bytes = result as? Data,
              let value = String(data: bytes, encoding: .utf8) else {
            throw ClientFailure("Keychain read failed (\(status)).")
        }
        return value
    }

    static func write(_ value: String, _ origin: String, _ name: String) throws {
        let request = query(origin, name)
        let changes = [kSecValueData as String: Data(value.utf8)]
        var status = SecItemUpdate(request as CFDictionary, changes as CFDictionary)
        if status == errSecItemNotFound {
            var item = request.merging(changes) { _, new in new }
            item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            status = SecItemAdd(item as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw ClientFailure("Keychain write failed (\(status)).") }
    }

    static func removeToken(_ origin: String) throws {
        let status = SecItemDelete(query(origin, "session") as CFDictionary)
        guard [errSecSuccess, errSecItemNotFound].contains(status) else {
            throw ClientFailure("Keychain removal failed (\(status)).")
        }
    }

    static func randomBytes() throws -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw ClientFailure("Secure random generator unavailable.")
        }
        return Data(bytes)
    }

    static func storageKey(_ origin: String) throws -> String {
        if let existing = try read(origin, "storage") { return existing }
        let key = try randomBytes().base64EncodedString()
        try write(key, origin, "storage")
        return key
    }
}
