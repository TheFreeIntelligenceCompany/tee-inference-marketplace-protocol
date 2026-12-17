import CryptoKit
import Foundation
import Security

enum X509SPKIExtractor {
    enum ExtractionError: LocalizedError {
        case invalidDER
        case missingSPKI

        var errorDescription: String? {
            switch self {
            case .invalidDER: return "Certificate is not valid ASN.1 DER."
            case .missingSPKI: return "Could not locate SubjectPublicKeyInfo in certificate."
            }
        }
    }

    /// Computes `0x<sha256-hex>` of the certificate's raw ASN.1 DER SubjectPublicKeyInfo.
    /// Byte-for-byte equivalent to OpenSSL `x509 -pubkey -noout | pkey -pubin -outform der | sha256`.
    static func spkiSHA256Hex(certificate: SecCertificate) throws -> String {
        let certData = SecCertificateCopyData(certificate) as Data
        let spkiDER = try extractSPKI(fromCertificateDER: certData)
        let digest = SHA256.hash(data: spkiDER)
        return "0x" + digest.map { String(format: "%02x", $0) }.joined()
    }

    /// Extracts the raw SubjectPublicKeyInfo TLV from an X.509 certificate's DER encoding.
    static func extractSPKI(fromCertificateDER der: Data) throws -> Data {
        let bytes = [UInt8](der)
        // Outer Certificate SEQUENCE
        let certNode = try parseTLV(bytes, at: 0)
        guard certNode.tag == 0x30 else { throw ExtractionError.invalidDER }

        // First child of Certificate is TBSCertificate SEQUENCE
        let tbsNode = try parseTLV(bytes, at: certNode.valueStart)
        guard tbsNode.tag == 0x30 else { throw ExtractionError.invalidDER }

        var cursor = tbsNode.valueStart
        let tbsEnd = tbsNode.end

        // Optional version [0] EXPLICIT (tag 0xA0)
        if cursor < tbsEnd, bytes[cursor] == 0xA0 {
            let versionNode = try parseTLV(bytes, at: cursor)
            cursor = versionNode.end
        }

        // Skip 5 mandatory fields: serialNumber, signature, issuer, validity, subject
        for _ in 0..<5 {
            guard cursor < tbsEnd else { throw ExtractionError.missingSPKI }
            let node = try parseTLV(bytes, at: cursor)
            cursor = node.end
        }

        // Next field is SubjectPublicKeyInfo (SEQUENCE, tag 0x30)
        guard cursor < tbsEnd else { throw ExtractionError.missingSPKI }
        let spkiNode = try parseTLV(bytes, at: cursor)
        guard spkiNode.tag == 0x30, spkiNode.end <= tbsEnd else {
            throw ExtractionError.missingSPKI
        }
        return Data(bytes[spkiNode.start..<spkiNode.end])
    }

    private struct TLV {
        let tag: UInt8
        let start: Int
        let valueStart: Int
        let end: Int
    }

    private static func parseTLV(_ bytes: [UInt8], at offset: Int) throws -> TLV {
        guard offset + 2 <= bytes.count else { throw ExtractionError.invalidDER }
        let tag = bytes[offset]
        let firstLenByte = bytes[offset + 1]
        var cursor = offset + 2
        let length: Int

        if firstLenByte & 0x80 == 0 {
            length = Int(firstLenByte)
        } else {
            let lenByteCount = Int(firstLenByte & 0x7F)
            guard lenByteCount > 0, lenByteCount <= 4, cursor + lenByteCount <= bytes.count else {
                throw ExtractionError.invalidDER
            }
            var acc = 0
            for _ in 0..<lenByteCount {
                acc = (acc << 8) | Int(bytes[cursor])
                cursor += 1
            }
            length = acc
        }

        let end = cursor + length
        guard end <= bytes.count else { throw ExtractionError.invalidDER }
        return TLV(tag: tag, start: offset, valueStart: cursor, end: end)
    }
}
