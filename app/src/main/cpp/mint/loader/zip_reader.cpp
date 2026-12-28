#include "mint/loader/zip_reader.h"
#include "mint/base/cancellation.h"
#include "mint/base/analysis_budget.h"

#include <algorithm>
#include <string_view>
#include <unordered_set>
#include <utility>

#include "mint/loader/bounded_inflate.h"

namespace mint {
namespace {

constexpr u32 kEocd = 0x06054b50;
constexpr u32 kCentral = 0x02014b50;
constexpr u32 kLocal = 0x04034b50;
constexpr u32 kCentralSignature = 0x05054b50;
constexpr u64 kEndRecordSize = 22;
constexpr u64 kCentralHeaderSize = 46;
constexpr u64 kLocalHeaderSize = 30;

bool read16(ByteView view, u64 offset, u16* value) { return view.read(offset, value); }
bool read32(ByteView view, u64 offset, u32* value) { return view.read(offset, value); }

}  // namespace

Status ZipReader::open(ByteView file) {
    file_ = {};
    centralOffset_ = 0;
    entries_.clear();
    file = file.withByteOrder(ByteOrder::kLittle);
    if (file.size() < kEndRecordSize)
        return Status::error(ErrorCode::kTruncated, "truncated ZIP end record");
    const u64 search = std::min<u64>(file.size(), 0xffff + kEndRecordSize);
    u64 eocd = kNoAddress;
    const u64 first = file.size() - search;
    u16 count = 0;
    u32 centralSize = 0, centralOffset = 0;
    for (u64 i = file.size() - kEndRecordSize;; --i) {
        u32 signature = 0;
        u16 comment = 0;
        if (read32(file, i, &signature) && signature == kEocd &&
            read16(file, i + 20, &comment) && comment == file.size() - i - kEndRecordSize) {
            read16(file, i + 10, &count);
            read32(file, i + 12, &centralSize);
            read32(file, i + 16, &centralOffset);
            // Comment bytes can resemble an end record. Require a plausible
            // directory before choosing a candidate.
            if (centralOffset <= i && centralSize == i - centralOffset &&
                count <= centralSize / kCentralHeaderSize) {
                eocd = i;
                break;
            }
        }
        if (i == first) break;
    }
    if (eocd == kNoAddress) return Status::error(ErrorCode::kBadFormat, "ZIP end-of-central-directory not found");
    u16 disk = 0, centralDisk = 0, diskEntries = 0;
    read16(file, eocd + 4, &disk);
    read16(file, eocd + 6, &centralDisk);
    read16(file, eocd + 8, &diskEntries);
    if (disk || centralDisk || diskEntries != count)
        return Status::error(ErrorCode::kUnsupported, "multi-disk ZIP is unsupported");
    const ByteView central = file.subview(centralOffset, centralSize);
    std::vector<ZipEntry> entries;
    std::unordered_set<std::string_view> names;
    u64 cursor = 0;
    for (u32 i = 0; i < count; ++i) {
        cancellation::poll(i);
        u32 signature = 0, crc = 0, compressed = 0, uncompressed = 0, local = 0;
        u16 nameSize = 0, extraSize = 0, commentSize = 0, method = 0, localDisk = 0;
        if (!central.covers(cursor, kCentralHeaderSize) ||
            !read32(central, cursor, &signature) || signature != kCentral)
            return Status::error(ErrorCode::kBadFormat, "invalid ZIP central entry");
        read16(central, cursor + 10, &method);
        read32(central, cursor + 16, &crc);
        read32(central, cursor + 20, &compressed);
        read32(central, cursor + 24, &uncompressed);
        read16(central, cursor + 28, &nameSize);
        read16(central, cursor + 30, &extraSize);
        read16(central, cursor + 32, &commentSize);
        read16(central, cursor + 34, &localDisk);
        read32(central, cursor + 42, &local);
        cursor += kCentralHeaderSize;
        const u64 fieldsSize = static_cast<u64>(nameSize) + extraSize + commentSize;
        if (!nameSize || !central.covers(cursor, fieldsSize) || localDisk ||
            local > centralOffset || kLocalHeaderSize > centralOffset - local)
            return Status::error(ErrorCode::kBadFormat, "invalid ZIP entry extent");
        const std::string_view name(reinterpret_cast<const char*>(central.data() + cursor), nameSize);
        if (!names.insert(name).second)
            return Status::error(ErrorCode::kBadFormat, "duplicate ZIP entry name");
        entries.push_back({std::string(name), method, crc, compressed, uncompressed, local});
        cursor += fieldsSize;
    }
    if (cursor != central.size()) {
        u32 signature = 0;
        u16 length = 0;
        if (!read32(central, cursor, &signature) || signature != kCentralSignature ||
            !read16(central, cursor + 4, &length) || central.size() - cursor != 6u + length)
            return Status::error(ErrorCode::kBadFormat, "unexpected bytes in ZIP central directory");
    }
    file_ = file;
    centralOffset_ = centralOffset;
    entries_ = std::move(entries);
    return Status::success();
}

const ZipEntry* ZipReader::find(const std::string& name) const {
    for (const ZipEntry& entry : entries_) if (entry.name == name) return &entry;
    return nullptr;
}

Status ZipReader::extract(const std::string& name, std::vector<u8>* output) const {
    const ZipEntry* entry = find(name);
    return entry ? extract(*entry, output) : Status::error(ErrorCode::kNotFound, "ZIP entry not found: " + name);
}

Status ZipReader::extract(const ZipEntry& entry, std::vector<u8>* output) const {
    if (!output) return Status::error(ErrorCode::kInternalError, "null ZIP output");
    const ByteView payload = file_.subview(0, centralOffset_);
    const u64 offset = entry.localHeaderOffset;
    u32 signature = 0;
    u16 flags = 0, method = 0, nameSize = 0, extraSize = 0;
    if (!payload.covers(offset, kLocalHeaderSize) ||
        !read32(payload, offset, &signature) || signature != kLocal)
        return Status::error(ErrorCode::kTruncated, "truncated ZIP local header");
    read16(payload, offset + 6, &flags);
    read16(payload, offset + 8, &method);
    read16(payload, offset + 26, &nameSize);
    read16(payload, offset + 28, &extraSize);
    const u64 nameOffset = offset + kLocalHeaderSize;
    const u64 fieldsSize = static_cast<u64>(nameSize) + extraSize;
    if (!payload.covers(nameOffset, fieldsSize) ||
        std::string_view(reinterpret_cast<const char*>(payload.data() + nameOffset), nameSize) != entry.name ||
        method != entry.method)
        return Status::error(ErrorCode::kBadFormat, "ZIP local name or method differs from directory");
    if ((flags & 1) || (method != 0 && method != 8))
        return Status::error(ErrorCode::kUnsupported, "ZIP encryption or compression method unsupported");
    const u64 dataOffset = nameOffset + fieldsSize;
    if (entry.uncompressedSize > budget::limits().extractedBytes)
        return budget::Exceeded{"ZIP extracted bytes", budget::limits().extractedBytes}.status();
    if (!payload.covers(dataOffset, entry.compressedSize))
        return Status::error(ErrorCode::kTruncated, "ZIP data outside archive");
    if (method == 0 && entry.compressedSize != entry.uncompressedSize)
        return Status::error(ErrorCode::kBadFormat, "stored ZIP size mismatch");
    const ByteView compressed = payload.subview(dataOffset, entry.compressedSize);
    constexpr size_t chunk = 64 * 1024;
    std::vector<u8> decoded;
    if (method == 0) {
        decoded.reserve(compressed.size());
        for (size_t at = 0; at < compressed.size(); at += chunk) {
            cancellation::checkpoint();
            const size_t count = std::min<size_t>(chunk, compressed.size() - at);
            decoded.insert(decoded.end(), compressed.data() + at, compressed.data() + at + count);
        }
    } else {
        const auto result = boundedInflate(compressed, -MAX_WBITS, entry.uncompressedSize, true, &decoded);
        if (result == InflateResult::kInitFailed)
            return Status::error(ErrorCode::kInternalError, "zlib initialization failed");
        if (result != InflateResult::kSuccess)
            return Status::error(ErrorCode::kBadFormat, "invalid deflated ZIP entry");
    }
    uLong crc = crc32(0, Z_NULL, 0);
    for (size_t at = 0; at < decoded.size(); at += chunk) {
        cancellation::checkpoint();
        crc = crc32(crc, decoded.data() + at, static_cast<uInt>(std::min(chunk, decoded.size() - at)));
    }
    if (crc != entry.crc32)
        return Status::error(ErrorCode::kBadFormat, "ZIP entry checksum mismatch");
    *output = std::move(decoded);
    return Status::success();
}

}  // namespace mint
