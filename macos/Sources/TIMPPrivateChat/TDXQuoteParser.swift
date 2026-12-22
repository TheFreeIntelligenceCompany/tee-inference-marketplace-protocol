import Foundation

struct ParsedTDXQuote: Equatable {
    let version: Int
    let mrtd: String
    let rtmr0: String
    let rtmr1: String
    let rtmr2: String
    let rtmr3: String
    let reportData32: String
}

enum TDXQuoteParser {
    enum ParseError: LocalizedError {
        case invalidHex
        case truncated(String)
        case unsupportedVersion(UInt16)
        case unexpectedTEEType(UInt32)
        case unsupportedV5BodyType(UInt16)

        var errorDescription: String? {
            switch self {
            case .invalidHex:
                return "TDX quote is not valid hexadecimal."
            case .truncated(let detail):
                return "TDX quote truncated: \(detail)"
            case .unsupportedVersion(let v):
                return "Unsupported Intel TDX quote version \(v)."
            case .unexpectedTEEType(let t):
                return String(format: "Unexpected TEE type 0x%08x (expected TDX 0x00000081).", t)
            case .unsupportedV5BodyType(let bt):
                return "Unsupported TDX v5 report body type \(bt)."
            }
        }
    }

    /// Parses Intel TDX DCAP v4/v5 quote binary (mirrors `protocol/timp/registry.py` and `demo/timp-web3-chat.js`).
    static func parse(hexString: String) throws -> ParsedTDXQuote {
        guard let quote = HexCodec.decode(hexString) else {
            throw ParseError.invalidHex
        }
        guard quote.count >= 48 else {
            throw ParseError.truncated("header requires 48 bytes, got \(quote.count)")
        }

        let version = readUInt16LE(quote, offset: 0)
        let teeType = readUInt32LE(quote, offset: 4)

        guard version == 4 || version == 5 else {
            throw ParseError.unsupportedVersion(version)
        }
        guard teeType == 0x00000081 else {
            throw ParseError.unexpectedTEEType(teeType)
        }

        var bodyOffset = 48
        var bodySize = 584

        if version == 5 {
            guard quote.count >= 54 else {
                throw ParseError.truncated("v5 body header requires 54 bytes")
            }
            let bodyType = readUInt16LE(quote, offset: 48)
            let parsedBodySize = Int(readUInt32LE(quote, offset: 50))
            guard (bodyType == 2 || bodyType == 3), parsedBodySize >= 584 else {
                throw ParseError.unsupportedV5BodyType(bodyType)
            }
            bodyOffset = 54
            bodySize = parsedBodySize
        }

        guard quote.count >= bodyOffset + bodySize else {
            throw ParseError.truncated("report body requires \(bodyOffset + bodySize) bytes, got \(quote.count)")
        }

        let body = quote.subdata(in: bodyOffset..<(bodyOffset + bodySize))
        let mrtd = HexCodec.encode(body.subdata(in: 136..<184), prefix: false)
        let rtmr0 = HexCodec.encode(body.subdata(in: 328..<376), prefix: false)
        let rtmr1 = HexCodec.encode(body.subdata(in: 376..<424), prefix: false)
        let rtmr2 = HexCodec.encode(body.subdata(in: 424..<472), prefix: false)
        let rtmr3 = HexCodec.encode(body.subdata(in: 472..<520), prefix: false)
        let reportData32 = HexCodec.encode(body.subdata(in: 520..<552), prefix: false)

        return ParsedTDXQuote(
            version: Int(version),
            mrtd: mrtd,
            rtmr0: rtmr0,
            rtmr1: rtmr1,
            rtmr2: rtmr2,
            rtmr3: rtmr3,
            reportData32: reportData32
        )
    }

    private static func readUInt16LE(_ data: Data, offset: Int) -> UInt16 {
        let b0 = UInt16(data[offset])
        let b1 = UInt16(data[offset + 1]) << 8
        return b0 | b1
    }

    private static func readUInt32LE(_ data: Data, offset: Int) -> UInt32 {
        let b0 = UInt32(data[offset])
        let b1 = UInt32(data[offset + 1]) << 8
        let b2 = UInt32(data[offset + 2]) << 16
        let b3 = UInt32(data[offset + 3]) << 24
        return b0 | b1 | b2 | b3
    }
}
