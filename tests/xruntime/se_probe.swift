// macOS Apple Silicon Secure Enclave ML-DSA-65 interop probe (U12 / R15).
// Emits JSON `{ available, pk_raw_b64, data_rep_len, msg_b64, sig_b64 }` so
// `xruntime_helper verify` confirms Rust <-> Secure Enclave empty-context interop.

import Foundation
import CryptoKit

struct ProbeResult: Encodable {
    let available: Bool
    let pk_raw_b64: String?
    let data_rep_len: Int?
    let msg_b64: String?
    let sig_b64: String?
    let note: String?
}

func emit(_ res: ProbeResult) {
    let data = try! JSONEncoder().encode(res)
    print(String(data: data, encoding: .utf8)!)
}

let msg = Data("layr0-macos-se-mldsa65-v2".utf8)

#if compiler(>=6.2)
if #available(macOS 26.0, *) {
    if SecureEnclave.isAvailable {
        do {
            let priv = try SecureEnclave.MLDSA65.PrivateKey()
            let pub = priv.publicKey.rawRepresentation
            let sig = try priv.signature(for: msg)
            emit(ProbeResult(
                available: true,
                pk_raw_b64: pub.base64EncodedString(),
                data_rep_len: priv.dataRepresentation.count,
                msg_b64: msg.base64EncodedString(),
                sig_b64: sig.base64EncodedString(),
                note: nil
            ))
        } catch {
            emit(ProbeResult(
                available: false,
                pk_raw_b64: nil,
                data_rep_len: nil,
                msg_b64: nil,
                sig_b64: nil,
                note: "SE MLDSA65 unavailable or denied: \(error)"
            ))
        }
    } else {
        emit(ProbeResult(
            available: false,
            pk_raw_b64: nil,
            data_rep_len: nil,
            msg_b64: nil,
            sig_b64: nil,
            note: "SecureEnclave.isAvailable == false (virtualized runner)"
        ))
    }
} else {
    emit(ProbeResult(
        available: false,
        pk_raw_b64: nil,
        data_rep_len: nil,
        msg_b64: nil,
        sig_b64: nil,
        note: "macOS version lacks SecureEnclave.MLDSA65 API"
    ))
}
#else
emit(ProbeResult(
    available: false,
    pk_raw_b64: nil,
    data_rep_len: nil,
    msg_b64: nil,
    sig_b64: nil,
    note: "Swift compiler/SDK predates CryptoKit SecureEnclave.MLDSA65"
))
#endif
