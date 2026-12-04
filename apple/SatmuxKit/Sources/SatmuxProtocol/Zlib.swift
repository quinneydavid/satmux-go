import Foundation
#if canImport(Compression)
import Compression
#endif

/// The relay compresses stream data with Python's zlib.compress (zlib format: a 2-byte header,
/// raw DEFLATE, a 4-byte Adler-32). Apple's COMPRESSION_ZLIB reads raw DEFLATE, so the wrapper is
/// stripped here. Relay chunks are at most 16 KiB before compression.
public enum Zlib {
    public static func inflate(_ data: Data, limit: Int = 1 << 20) -> Data? {
        #if canImport(Compression)
        guard data.count > 6, data[data.startIndex] & 0x0F == 8 else { return nil }   // CM = deflate
        let raw = data.subdata(in: data.startIndex + 2..<data.endIndex - 4)
        var capacity = 64 * 1024
        while capacity <= limit {
            var out = Data(count: capacity)
            let produced = out.withUnsafeMutableBytes { dst -> Int in
                raw.withUnsafeBytes { src -> Int in
                    guard let dstBase = dst.bindMemory(to: UInt8.self).baseAddress,
                          let srcBase = src.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                    return compression_decode_buffer(dstBase, capacity, srcBase, raw.count, nil, COMPRESSION_ZLIB)
                }
            }
            if produced == 0 { return raw.isEmpty ? Data() : nil }
            if produced < capacity {
                out.count = produced
                return out
            }
            capacity *= 4   // filled the buffer exactly: there may be more
        }
        return nil
        #else
        return nil   // Linux builds (tests of the pure core) have no Compression framework
        #endif
    }
}
