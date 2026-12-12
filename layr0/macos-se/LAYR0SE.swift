// macOS Secure Enclave ML-DSA-65 + Keychain custody shim (KTD9 / R18).
//
// Linked ONLY on `cfg(target_os = "macos")` via `layr0/build.rs`.
// Uses `CryptoKit.SecureEnclave.MLDSA65.PrivateKey` with explicit
// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` + `.privateKeyUsage`
// access control when available on macOS 26.0+ Apple Silicon, and stores
// custody bundles in macOS Keychain (`dev.layr0.agent`).

import Foundation
import CryptoKit
import Security

private let MLDSA65_PK_LEN = 1952
private let MLDSA65_SIG_LEN = 3309

/// Returns 1 if hardware Secure Enclave ML-DSA-65 is available on this Mac, 0 otherwise.
@_cdecl("layr0_se_is_available")
public func layr0_se_is_available() -> Int32 {
    #if compiler(>=6.2)
    if #available(macOS 26.0, *) {
        return SecureEnclave.isAvailable ? 1 : 0
    }
    #endif
    return 0
}

/// Generate a fresh hardware-backed ML-DSA-65 private key in the Secure Enclave
/// with explicit `AfterFirstUnlockThisDeviceOnly` + `.privateKeyUsage` access control.
///
/// Writes:
/// - `pub_out` (`MLDSA65_PK_LEN` = 1,952 raw bytes)
/// - `data_rep_out` (SE-wrapped `dataRepresentation`, typically 2,177 bytes)
/// - `data_rep_len_out` (actual byte length of `dataRepresentation`)
///
/// Returns 0 on success, negative error code on failure.
@_cdecl("layr0_se_mldsa65_generate")
public func layr0_se_mldsa65_generate(
    _ pubOut: UnsafeMutablePointer<UInt8>?,
    _ pubCap: Int,
    _ dataRepOut: UnsafeMutablePointer<UInt8>?,
    _ dataRepCap: Int,
    _ dataRepLenOut: UnsafeMutablePointer<Int>?
) -> Int32 {
    guard let pubOut, let dataRepOut, let dataRepLenOut else {
        return -1
    }
    guard pubCap >= MLDSA65_PK_LEN else {
        return -2
    }
    #if compiler(>=6.2)
    if #available(macOS 26.0, *) {
        guard SecureEnclave.isAvailable else {
            return -3
        }
        var accessErr: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            .privateKeyUsage,
            &accessErr
        ) else {
            return -7
        }
        do {
            let priv = try SecureEnclave.MLDSA65.PrivateKey(accessControl: accessControl)
            let pubBytes = priv.publicKey.rawRepresentation
            let dataRep = priv.dataRepresentation
            guard pubBytes.count == MLDSA65_PK_LEN else {
                return -4
            }
            guard dataRep.count > 0 && dataRep.count <= dataRepCap else {
                return -5
            }
            pubBytes.copyBytes(to: pubOut, count: MLDSA65_PK_LEN)
            dataRep.copyBytes(to: dataRepOut, count: dataRep.count)
            dataRepLenOut.pointee = dataRep.count
            return 0
        } catch {
            return -6
        }
    }
    #endif
    return -3
}

/// Derive the raw 1,952-byte ML-DSA-65 public key from a stored SE `dataRepresentation`.
///
/// Returns 0 on success, negative error code on failure.
@_cdecl("layr0_se_mldsa65_public_key")
public func layr0_se_mldsa65_public_key(
    _ dataRepPtr: UnsafePointer<UInt8>?,
    _ dataRepLen: Int,
    _ pubOut: UnsafeMutablePointer<UInt8>?,
    _ pubCap: Int
) -> Int32 {
    guard let dataRepPtr, let pubOut, dataRepLen > 0 else {
        return -1
    }
    guard pubCap >= MLDSA65_PK_LEN else {
        return -2
    }
    #if compiler(>=6.2)
    if #available(macOS 26.0, *) {
        guard SecureEnclave.isAvailable else {
            return -3
        }
        do {
            let rep = Data(bytes: dataRepPtr, count: dataRepLen)
            let priv = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: rep)
            let pubBytes = priv.publicKey.rawRepresentation
            guard pubBytes.count == MLDSA65_PK_LEN else {
                return -4
            }
            pubBytes.copyBytes(to: pubOut, count: MLDSA65_PK_LEN)
            return 0
        } catch {
            return -6
        }
    }
    #endif
    return -3
}

/// Sign `msg` (empty context, FIPS 204 pure ML-DSA-65) inside the Secure Enclave using
/// the hardware-wrapped `dataRepresentation`. Private key bytes never leave the SE.
///
/// Returns 0 on success, negative error code on failure.
@_cdecl("layr0_se_mldsa65_sign")
public func layr0_se_mldsa65_sign(
    _ dataRepPtr: UnsafePointer<UInt8>?,
    _ dataRepLen: Int,
    _ msgPtr: UnsafePointer<UInt8>?,
    _ msgLen: Int,
    _ sigOut: UnsafeMutablePointer<UInt8>?,
    _ sigCap: Int,
    _ sigLenOut: UnsafeMutablePointer<Int>?
) -> Int32 {
    guard let dataRepPtr, let sigOut, let sigLenOut, dataRepLen > 0, msgLen >= 0 else {
        return -1
    }
    guard sigCap >= MLDSA65_SIG_LEN else {
        return -2
    }
    #if compiler(>=6.2)
    if #available(macOS 26.0, *) {
        guard SecureEnclave.isAvailable else {
            return -3
        }
        do {
            let rep = Data(bytes: dataRepPtr, count: dataRepLen)
            let priv = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: rep)
            let msg: Data
            if let msgPtr, msgLen > 0 {
                msg = Data(bytes: msgPtr, count: msgLen)
            } else {
                msg = Data()
            }
            let sig = try priv.signature(for: msg)
            guard sig.count == MLDSA65_SIG_LEN else {
                return -4
            }
            sig.copyBytes(to: sigOut, count: sig.count)
            sigLenOut.pointee = sig.count
            return 0
        } catch {
            return -6
        }
    }
    #endif
    return -3
}

/// Store or atomically update a secret blob in the macOS Keychain with
/// `AfterFirstUnlockThisDeviceOnly` (Round-2 P2-2: uses `SecItemUpdate` in place
/// and falls back to `SecItemAdd` ONLY on `errSecItemNotFound`, never delete-then-add).
/// Returns 0 on success, or OSStatus (non-zero) on failure.
@_cdecl("layr0_keychain_set")
public func layr0_keychain_set(
    _ servicePtr: UnsafePointer<CChar>?,
    _ accountPtr: UnsafePointer<CChar>?,
    _ dataPtr: UnsafePointer<UInt8>?,
    _ dataLen: Int
) -> Int32 {
    guard let servicePtr, let accountPtr, let dataPtr, dataLen >= 0 else {
        return -1
    }
    let service = String(cString: servicePtr)
    let account = String(cString: accountPtr)
    let data = Data(bytes: dataPtr, count: dataLen)

    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
    ]
    let updateAttrs: [String: Any] = [
        kSecValueData as String: data,
        kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    ]
    let updateStatus = SecItemUpdate(query as CFDictionary, updateAttrs as CFDictionary)
    if updateStatus == errSecSuccess {
        return 0
    }
    if updateStatus != errSecItemNotFound {
        return Int32(updateStatus)
    }

    var addAttrs = query
    addAttrs[kSecValueData as String] = data
    addAttrs[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    let addStatus = SecItemAdd(addAttrs as CFDictionary, nil)
    return addStatus == errSecSuccess ? 0 : Int32(addStatus)
}

/// Fetch a secret blob from the macOS Keychain.
/// Returns 0 on success (writing length to `outLen`), 1 if not found, or negative/OSStatus error.
@_cdecl("layr0_keychain_get")
public func layr0_keychain_get(
    _ servicePtr: UnsafePointer<CChar>?,
    _ accountPtr: UnsafePointer<CChar>?,
    _ outBuf: UnsafeMutablePointer<UInt8>?,
    _ outCap: Int,
    _ outLen: UnsafeMutablePointer<Int>?
) -> Int32 {
    guard let servicePtr, let accountPtr, let outBuf, let outLen, outCap > 0 else {
        return -1
    }
    let service = String(cString: servicePtr)
    let account = String(cString: accountPtr)

    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecReturnData as String: true,
        kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound {
        return 1
    }
    guard status == errSecSuccess, let data = item as? Data else {
        return status == 0 ? -2 : Int32(status)
    }
    guard data.count <= outCap else {
        return -5
    }
    data.copyBytes(to: outBuf, count: data.count)
    outLen.pointee = data.count
    return 0
}

/// Delete a secret blob from the macOS Keychain.
/// Returns 0 on success (or if item did not exist), or OSStatus on error.
@_cdecl("layr0_keychain_delete")
public func layr0_keychain_delete(
    _ servicePtr: UnsafePointer<CChar>?,
    _ accountPtr: UnsafePointer<CChar>?
) -> Int32 {
    guard let servicePtr, let accountPtr else {
        return -1
    }
    let service = String(cString: servicePtr)
    let account = String(cString: accountPtr)
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
    ]
    let status = SecItemDelete(query as CFDictionary)
    return (status == errSecSuccess || status == errSecItemNotFound) ? 0 : Int32(status)
}
