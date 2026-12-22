import Foundation

/// Reads one file out of a zip (1Password's .1pux is one). Foundation has no zip reader that also works on Linux.
enum Zip {
    static let limit = 256 << 20

    static func isZip(_ d: Data) -> Bool { d.starts(with: [0x50, 0x4B, 0x03, 0x04]) }

    /// The named file's contents, or nil when the zip doesn't have it.
    static func entry(_ name: String, in data: Data) throws -> Data? {
        let b = [UInt8](data)
        let broken = Import.NotAnExport(message: "This file is damaged: it can't be unpacked.")
        func num(_ at: Int, _ size: Int) throws -> Int {
            guard at >= 0, at + size <= b.count else { throw broken }
            return (0..<size).reduce(0) { $0 | Int(b[at + $1]) << (8 * $1) }
        }
        // The directory at the end lists the files; its own end record is followed by a comment of up to 64 KB.
        guard b.count >= 22, let end = stride(from: b.count - 22, through: max(0, b.count - 22 - 0xFFFF), by: -1)
            .first(where: { b[$0] == 0x50 && b[$0 + 1] == 0x4B && b[$0 + 2] == 5 && b[$0 + 3] == 6 }) else { throw broken }
        var at = try num(end + 16, 4)
        for _ in 0..<(try num(end + 10, 2)) {
            guard try num(at, 4) == 0x0201_4B50 else { throw broken }
            let method = try num(at + 10, 2), crc = try num(at + 16, 4), packed = try num(at + 20, 4), size = try num(at + 24, 4)
            let nameLength = try num(at + 28, 2), local = try num(at + 42, 4)
            guard at + 46 + nameLength <= b.count else { throw broken }
            if b[(at + 46)..<(at + 46 + nameLength)].elementsEqual(name.utf8) {
                guard try num(local, 4) == 0x0403_4B50 else { throw broken }
                let start = local + 30 + (try num(local + 26, 2)) + (try num(local + 28, 2))
                guard start + packed <= b.count, size <= limit else { throw broken }
                let raw = b[start..<(start + packed)]
                let out: [UInt8]
                switch method {
                case 0: out = Array(raw)
                case 8:
                    guard let o = Inflate.run(Array(raw), size: size) else { throw broken }
                    out = o
                default: throw broken
                }
                guard out.count == size, crc32(out) == UInt32(crc) else { throw broken }
                return Data(out)
            }
            at += 46 + nameLength + (try num(at + 30, 2)) + (try num(at + 32, 2))
        }
        return nil
    }

    static func crc32(_ b: [UInt8]) -> UInt32 {
        let table = (0..<256).map { n in (0..<8).reduce(UInt32(n)) { c, _ in c & 1 == 1 ? 0xEDB8_8320 ^ (c >> 1) : c >> 1 } }
        return ~b.reduce(~UInt32(0)) { table[Int(($0 ^ UInt32($1)) & 0xFF)] ^ ($0 >> 8) }
    }
}

/// Raw DEFLATE (RFC 1951).
enum Inflate {
    private struct Huffman {
        var counts = [Int](repeating: 0, count: 16), symbols: [Int]

        /// nil when the lengths describe more codes than fit.
        init?(_ lengths: ArraySlice<Int>) {
            for l in lengths { counts[l] += 1 }
            counts[0] = 0
            var left = 1, offsets = [Int](repeating: 0, count: 16)
            for l in 1..<16 {
                left = left * 2 - counts[l]
                if left < 0 { return nil }
                if l < 15 { offsets[l + 1] = offsets[l] + counts[l] }
            }
            symbols = [Int](repeating: 0, count: lengths.count)
            for (s, l) in lengths.enumerated() where l > 0 {
                symbols[offsets[l]] = s
                offsets[l] += 1
            }
        }
    }

    private static let lengthBase = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258]
    private static let lengthExtra = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0]
    private static let distBase = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577]
    private static let distExtra = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13]
    private static let order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]

    /// Unpacks to exactly `size` bytes; nil for damaged data or any other size.
    static func run(_ b: [UInt8], size: Int) -> [UInt8]? {
        var out: [UInt8] = [], pos = 0, bit = 0
        func bits(_ n: Int) -> Int? {
            var v = 0
            for i in 0..<n {
                guard pos < b.count else { return nil }
                v |= Int(b[pos] >> UInt8(bit) & 1) << i
                bit += 1
                if bit == 8 { bit = 0; pos += 1 }
            }
            return v
        }
        func symbol(_ h: Huffman) -> Int? {
            var code = 0, first = 0, index = 0
            for l in 1..<16 {
                guard let x = bits(1) else { return nil }
                code |= x
                let n = h.counts[l]
                if code - n < first { return h.symbols[index + code - first] }
                index += n
                first = (first + n) << 1
                code <<= 1
            }
            return nil
        }
        while true {
            guard let last = bits(1), let type = bits(2) else { return nil }
            var literals: Huffman?, distances: Huffman?
            switch type {
            case 0:
                if bit > 0 { bit = 0; pos += 1 }
                guard pos + 4 <= b.count else { return nil }
                let n = Int(b[pos]) | Int(b[pos + 1]) << 8
                guard n == ~(Int(b[pos + 2]) | Int(b[pos + 3]) << 8) & 0xFFFF, pos + 4 + n <= b.count, out.count + n <= size else { return nil }
                out += b[(pos + 4)..<(pos + 4 + n)]
                pos += 4 + n
            case 1:
                let l = [Int](repeating: 8, count: 144) + [Int](repeating: 9, count: 112) + [Int](repeating: 7, count: 24) + [Int](repeating: 8, count: 8)
                literals = Huffman(l[...])
                distances = Huffman([Int](repeating: 5, count: 30)[...])
            case 2:
                guard let nl = bits(5), let nd = bits(5), let nc = bits(4), nl <= 29, nd <= 29 else { return nil }
                var lengths = [Int](repeating: 0, count: 19)
                for i in 0..<(nc + 4) {
                    guard let v = bits(3) else { return nil }
                    lengths[order[i]] = v
                }
                guard let codes = Huffman(lengths[...]) else { return nil }
                let total = nl + 257 + nd + 1
                lengths = []
                while lengths.count < total {
                    guard let s = symbol(codes) else { return nil }
                    if s < 16 { lengths.append(s); continue }
                    var value = 0, n = 0
                    if s == 16 {
                        guard let prev = lengths.last, let x = bits(2) else { return nil }
                        (value, n) = (prev, 3 + x)
                    } else {
                        guard let x = bits(s == 17 ? 3 : 7) else { return nil }
                        n = (s == 17 ? 3 : 11) + x
                    }
                    lengths += [Int](repeating: value, count: n)
                }
                guard lengths.count == total, lengths[256] > 0 else { return nil }
                literals = Huffman(lengths[..<(nl + 257)])
                distances = Huffman(lengths[(nl + 257)...])
            default: return nil
            }
            if type != 0 {
                guard let literals, let distances else { return nil }
                while true {
                    guard let s = symbol(literals) else { return nil }
                    if s == 256 { break }
                    if s < 256 {
                        guard out.count < size else { return nil }
                        out.append(UInt8(s))
                        continue
                    }
                    guard s - 257 < 29, let le = bits(lengthExtra[s - 257]), let d = symbol(distances), d < 30, let de = bits(distExtra[d]) else { return nil }
                    let n = lengthBase[s - 257] + le, back = distBase[d] + de
                    guard back <= out.count, out.count + n <= size else { return nil }
                    for _ in 0..<n { out.append(out[out.count - back]) }
                }
            }
            if last == 1 { return out.count == size ? out : nil }
        }
    }
}
