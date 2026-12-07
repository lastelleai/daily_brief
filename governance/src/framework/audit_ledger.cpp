#include "audit_ledger.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <ctime>
#include <iostream>
#include <mutex>
#include <set>

namespace lastelle {

namespace {

constexpr size_t kSha3512Rate = 72;
constexpr size_t kSha3512DigestBytes = 64;
constexpr size_t kKmac256Rate = 136;
constexpr size_t kMinAuditKeyBytes = 32;
constexpr size_t kMaxAuditKeyBytes = 4096;
constexpr size_t kMaxDetailBytes = 1024;
constexpr size_t kAuditTailReadWindow = 65536;
constexpr size_t kMaxAuditLedgerBytes = size_t{64} * 1024 * 1024;

constexpr std::array<uint64_t, 24> kKeccakRoundConstants = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL, 0x000000000000808bULL,
    0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL, 0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

constexpr std::array<unsigned int, 25> kKeccakRhoOffsets = {0,  1,  62, 28, 27, 36, 44, 6,  55, 20, 3,  10, 43,
                                                            25, 39, 41, 45, 15, 21, 8,  18, 2,  61, 56, 14};

uint64_t rotl64(uint64_t x, unsigned int n) {
    if (n == 0) return x;
    return (x << n) | (x >> (64U - n));
}

void keccak_f1600(std::array<uint64_t, 25>& state) {
    for (uint64_t rc : kKeccakRoundConstants) {
        std::array<uint64_t, 5> c{};
        for (size_t x = 0; x < 5; ++x) {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        std::array<uint64_t, 5> d{};
        for (size_t x = 0; x < 5; ++x) {
            d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
        }
        for (size_t x = 0; x < 5; ++x) {
            for (size_t y = 0; y < 5; ++y) {
                state[x + 5 * y] ^= d[x];
            }
        }
        std::array<uint64_t, 25> b{};
        for (size_t x = 0; x < 5; ++x) {
            for (size_t y = 0; y < 5; ++y) {
                size_t dst_x = y;
                size_t dst_y = (2 * x + 3 * y) % 5;
                b[dst_x + 5 * dst_y] = rotl64(state[x + 5 * y], kKeccakRhoOffsets[x + 5 * y]);
            }
        }
        for (size_t x = 0; x < 5; ++x) {
            for (size_t y = 0; y < 5; ++y) {
                state[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]);
            }
        }
        state[0] ^= rc;
    }
}

void xor_block_into_state(std::array<uint64_t, 25>& state, const uint8_t* block, size_t rate) {
    for (size_t i = 0; i < rate; i += 8) {
        uint64_t lane = 0;
        for (size_t j = 0; j < 8; ++j) {
            lane |= static_cast<uint64_t>(block[i + j]) << (8U * j);
        }
        state[i / 8] ^= lane;
    }
}

struct SpongeParams {
    size_t rate = 0;
    uint8_t domain_suffix = 0;
    size_t output_bytes = 0;
};

std::string bytes_to_hex(const std::vector<uint8_t>& bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4U) & 0x0FU]);
        out.push_back(kHex[b & 0x0FU]);
    }
    return out;
}

std::vector<uint8_t> keccak_sponge(const std::vector<uint8_t>& input, const SpongeParams& params) {
    std::array<uint64_t, 25> state{};
    std::array<uint8_t, 200> block{};
    size_t offset = 0;
    while (input.size() - offset >= params.rate) {
        xor_block_into_state(state, input.data() + offset, params.rate);
        keccak_f1600(state);
        offset += params.rate;
    }
    size_t rem = input.size() - offset;
    block.fill(0);
    if (rem > 0) std::memcpy(block.data(), input.data() + offset, rem);
    block[rem] ^= params.domain_suffix;
    block[params.rate - 1] ^= 0x80U;
    xor_block_into_state(state, block.data(), params.rate);
    keccak_f1600(state);

    std::vector<uint8_t> out;
    out.reserve(params.output_bytes);
    while (out.size() < params.output_bytes) {
        for (size_t i = 0; i < params.rate && out.size() < params.output_bytes; ++i) {
            uint64_t lane = state[i / 8];
            out.push_back(static_cast<uint8_t>((lane >> (8U * (i % 8))) & 0xFFU));
        }
        if (out.size() < params.output_bytes) keccak_f1600(state);
    }
    return out;
}

std::vector<uint8_t> encode_length_bytes(uint64_t value) {
    if (value == 0) return {0};
    std::vector<uint8_t> rev;
    while (value > 0) {
        rev.push_back(static_cast<uint8_t>(value & 0xFFU));
        value >>= 8U;
    }
    std::reverse(rev.begin(), rev.end());
    return rev;
}

void append_left_encode(std::vector<uint8_t>& dst, uint64_t value) {
    std::vector<uint8_t> mag = encode_length_bytes(value);
    dst.push_back(static_cast<uint8_t>(mag.size()));
    dst.insert(dst.end(), mag.begin(), mag.end());
}

void append_right_encode(std::vector<uint8_t>& dst, uint64_t value) {
    std::vector<uint8_t> mag = encode_length_bytes(value);
    dst.insert(dst.end(), mag.begin(), mag.end());
    dst.push_back(static_cast<uint8_t>(mag.size()));
}

void append_encode_string(std::vector<uint8_t>& dst, const std::string& text) {
    append_left_encode(dst, static_cast<uint64_t>(text.size()) * 8ULL);
    dst.insert(dst.end(), text.begin(), text.end());
}

void append_bytepad(std::vector<uint8_t>& dst, const std::vector<uint8_t>& payload, size_t rate) {
    size_t start = dst.size();
    append_left_encode(dst, static_cast<uint64_t>(rate));
    dst.insert(dst.end(), payload.begin(), payload.end());
    size_t len = dst.size() - start;
    size_t rem = len % rate;
    if (rem != 0) dst.insert(dst.end(), rate - rem, 0);
}

class FdGuard {
  public:
    explicit FdGuard(int fd) : fd_(fd) {}
    ~FdGuard() {
        if (fd_ >= 0) close(fd_);
    }
    FdGuard(const FdGuard&) = delete;
    FdGuard& operator=(const FdGuard&) = delete;
    int get() const { return fd_; }

  private:
    int fd_ = -1;
};

class IoGate {
  public:
    void acquire() {
        std::unique_lock<std::mutex> lock(mu_);
        cv_.wait(lock, [this]() { return !busy_; });
        busy_ = true;
    }

    void release() {
        {
            std::lock_guard<std::mutex> lock(mu_);
            busy_ = false;
        }
        cv_.notify_one();
    }

  private:
    std::mutex mu_;
    std::condition_variable cv_;
    bool busy_ = false;
};

class IoGateGuard {
  public:
    explicit IoGateGuard(IoGate& gate) : gate_(gate) { gate_.acquire(); }
    ~IoGateGuard() {
        try {
            gate_.release();
        } catch (const std::exception& ex) {
            std::cerr << "audit io gate release error: " << ex.what() << '\n';
        }
    }
    IoGateGuard(const IoGateGuard&) = delete;
    IoGateGuard& operator=(const IoGateGuard&) = delete;

  private:
    IoGate& gate_;
};

IoGate& audit_process_gate() {
    static IoGate gate;
    return gate;
}

std::mutex& telemetry_stderr_mutex() {
    static std::mutex mu;
    return mu;
}

int open_strict_regular_fd(const std::string& path, int flags, mode_t mode) {
    if (path.empty() || path.find('\0') != std::string::npos) throw std::runtime_error("empty or invalid file path");
    int fd = open(path.c_str(), flags | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, mode);
    if (fd < 0) {
        throw std::runtime_error("open failed for " + path + ": " + std::strerror(errno));
    }
    struct stat st{};
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        throw std::runtime_error("fstat failed for " + path + ": " + std::strerror(err));
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        throw std::runtime_error("path is not a regular file: " + path);
    }
    if (st.st_nlink != 1) {
        close(fd);
        throw std::runtime_error("hardlinked or unlinked file prohibited: " + path);
    }
    return fd;
}

struct LockedFileSpec {
    std::string path;
    int flags = 0;
    mode_t mode = 0;
    bool exclusive = false;
};

class LockedRegularFile {
  public:
    explicit LockedRegularFile(const LockedFileSpec& spec) : thread_gate_(audit_process_gate()) {
        fd_ = open_strict_regular_fd(spec.path, spec.flags, spec.mode);
        struct flock fl{};
        fl.l_type = spec.exclusive ? F_WRLCK : F_RDLCK;
        fl.l_whence = SEEK_SET;
        fl.l_start = 0;
        fl.l_len = 0;
        while (fcntl(fd_, F_SETLKW, &fl) != 0) {
            if (errno == EINTR) continue;
            int err = errno;
            close(fd_);
            fd_ = -1;
            throw std::runtime_error(std::string("fcntl lock failed: ") + std::strerror(err));
        }
    }
    ~LockedRegularFile() {
        if (fd_ >= 0) {
            struct flock fl{};
            fl.l_type = F_UNLCK;
            fl.l_whence = SEEK_SET;
            fl.l_start = 0;
            fl.l_len = 0;
            (void)fcntl(fd_, F_SETLK, &fl);
            close(fd_);
            fd_ = -1;
        }
    }
    LockedRegularFile(const LockedRegularFile&) = delete;
    LockedRegularFile& operator=(const LockedRegularFile&) = delete;
    int get() const { return fd_; }

  private:
    IoGateGuard thread_gate_;
    int fd_ = -1;
};

struct ReadFdSpec {
    int fd = -1;
    size_t max_bytes = 0;
};

std::string read_all_from_fd(const ReadFdSpec& spec) {
    if (lseek(spec.fd, 0, SEEK_SET) < 0) {
        throw std::runtime_error(std::string("lseek failed: ") + std::strerror(errno));
    }
    std::string content;
    char buf[4096];
    while (true) {
        size_t want = sizeof(buf);
        if (spec.max_bytes > 0) {
            if (content.size() >= spec.max_bytes) break;
            want = std::min(want, spec.max_bytes - content.size());
        }
        ssize_t n = read(spec.fd, buf, want);
        if (n < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error(std::string("read failed: ") + std::strerror(errno));
        }
        if (n == 0) break;
        content.append(buf, static_cast<size_t>(n));
    }
    return content;
}

void write_all_to_fd(int fd, const std::string& data) {
    size_t offset = 0;
    while (offset < data.size()) {
        ssize_t n = write(fd, data.data() + offset, data.size() - offset);
        if (n < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error(std::string("write failed: ") + std::strerror(errno));
        }
        if (n == 0) throw std::runtime_error("short write on audit/telemetry file");
        offset += static_cast<size_t>(n);
    }
}

bool is_lower_hex_128(const std::string& s) {
    if (s.size() != 128) return false;
    for (char c : s) {
        bool digit = (c >= '0' && c <= '9');
        bool hex_alpha = (c >= 'a' && c <= 'f');
        if (!digit && !hex_alpha) return false;
    }
    return true;
}

std::string genesis_hash() {
    return std::string(128, '0');
}

std::string truncate_detail(const std::string& detail) {
    if (detail.size() <= kMaxDetailBytes) return detail;
    return detail.substr(0, kMaxDetailBytes);
}

struct CanonicalAuditFields {
    int64_t seq = 0;
    std::string timestamp_utc;
    std::string prev_hash;
    AuditRecordInput record;
};

JsonObject build_hash_payload_object(const CanonicalAuditFields& fields) {
    JsonObject obj;
    obj["schema"] = "lastelle.audit.v1";
    obj["hash_alg"] = "sha3-512";
    obj["seq"] = fields.seq;
    obj["timestamp_utc"] = fields.timestamp_utc;
    obj["prev_hash"] = fields.prev_hash;
    obj["actor"] = fields.record.actor;
    obj["tool"] = fields.record.tool;
    obj["action"] = fields.record.action;
    obj["decision"] = fields.record.decision;
    obj["target"] = fields.record.target;
    JsonArray ids;
    ids.reserve(fields.record.gov_ids.size());
    for (const auto& id : fields.record.gov_ids)
        ids.emplace_back(id);
    obj["gov_ids"] = JsonValue(std::move(ids));
    obj["duration_us"] = fields.record.duration_us;
    obj["detail"] = fields.record.detail;
    return obj;
}

std::string compute_entry_hash(const JsonObject& payload_obj) {
    std::string domain = "LASTELLE-AUDIT-HASH-V1";
    domain.push_back('\0');
    domain += JsonValue(payload_obj).dump();
    return sha3_512_hex(domain);
}

std::string compute_entry_mac(const std::string& key, const JsonObject& obj_with_hash_and_mac_alg) {
    return kmac256_hex({key, JsonValue(obj_with_hash_and_mac_alg).dump(), "LASTELLE-AUDIT-V1", 64});
}

struct ChainInspectResult {
    bool valid = false;
    bool has_entries = false;
    bool authenticated_kmac = false;
    int64_t entry_count = 0;
    std::string head_hash;
    std::string error_stage;
    std::string error_message;
};

struct ChainInspectSpec {
    std::string raw_content;
    std::string key;
    bool has_key = false;
    bool allow_empty = false;
};

bool require_string_field(const JsonObject& obj, const char* key_name, std::string& out) {
    auto it = obj.find(key_name);
    if (it == obj.end() || !it->second.is_string()) return false;
    out = it->second.as_string();
    return true;
}

ChainInspectResult inspect_audit_chain(const ChainInspectSpec& spec) {
    ChainInspectResult res;
    res.head_hash = genesis_hash();
    if (spec.raw_content.empty()) {
        if (spec.allow_empty) {
            res.valid = true;
            res.authenticated_kmac = spec.has_key;
            return res;
        }
        res.error_stage = "parse";
        res.error_message = "Audit ledger file is empty.";
        return res;
    }
    if (spec.raw_content.back() != '\n') {
        res.error_stage = "truncation";
        res.error_message = "Audit ledger is missing trailing newline (truncated tail detected).";
        return res;
    }

    size_t pos = 0;
    int64_t expected_seq = 1;
    std::string expected_prev = genesis_hash();
    bool saw_mac_field = false;

    while (pos < spec.raw_content.size()) {
        size_t nl = spec.raw_content.find('\n', pos);
        if (nl == std::string::npos) break;
        std::string line = spec.raw_content.substr(pos, nl - pos);
        pos = nl + 1;
        if (line.empty()) {
            res.error_stage = "parse";
            res.error_message = "Blank line detected in audit ledger at entry " + std::to_string(expected_seq) + ".";
            return res;
        }
        JsonValue doc;
        try {
            doc = JsonValue::parse(line);
        } catch (const std::exception& ex) {
            res.error_stage = "parse";
            res.error_message =
                "Malformed JSON at entry " + std::to_string(expected_seq) + ": " + std::string(ex.what());
            return res;
        }
        if (!doc.is_object()) {
            res.error_stage = "schema";
            res.error_message = "Audit entry " + std::to_string(expected_seq) + " is not a JSON object.";
            return res;
        }
        const JsonObject& obj = doc.as_object();
        std::string schema;
        std::string hash_alg;
        std::string ts;
        std::string prev_hash;
        std::string actor;
        std::string tool;
        std::string action;
        std::string decision;
        std::string target;
        std::string detail;
        std::string entry_hash;

        if (!require_string_field(obj, "schema", schema) || schema != "lastelle.audit.v1") {
            res.error_stage = "schema";
            res.error_message = "Invalid or missing schema at entry " + std::to_string(expected_seq) + ".";
            return res;
        }
        if (!require_string_field(obj, "hash_alg", hash_alg) || hash_alg != "sha3-512") {
            res.error_stage = "algorithm";
            res.error_message =
                "Unsupported or downgraded hash_alg at entry " + std::to_string(expected_seq) + " (expected sha3-512).";
            return res;
        }
        auto seq_it = obj.find("seq");
        auto dur_it = obj.find("duration_us");
        auto gov_it = obj.find("gov_ids");
        if (seq_it == obj.end() || !seq_it->second.is_int() || dur_it == obj.end() || !dur_it->second.is_int() ||
            dur_it->second.as_int() < 0 || gov_it == obj.end() || !gov_it->second.is_array()) {
            res.error_stage = "schema";
            res.error_message =
                "Missing or invalid seq/duration_us/gov_ids at entry " + std::to_string(expected_seq) + ".";
            return res;
        }
        if (seq_it->second.as_int() != expected_seq) {
            res.error_stage = "sequence";
            res.error_message = "Sequence break at entry " + std::to_string(expected_seq) + " (found " +
                                std::to_string(seq_it->second.as_int()) + ").";
            return res;
        }
        if (!require_string_field(obj, "timestamp_utc", ts) || !require_string_field(obj, "prev_hash", prev_hash) ||
            !require_string_field(obj, "actor", actor) || !require_string_field(obj, "tool", tool) ||
            !require_string_field(obj, "action", action) || !require_string_field(obj, "decision", decision) ||
            !require_string_field(obj, "target", target) || !require_string_field(obj, "detail", detail) ||
            !require_string_field(obj, "entry_hash", entry_hash)) {
            res.error_stage = "schema";
            res.error_message = "Missing required string fields at entry " + std::to_string(expected_seq) + ".";
            return res;
        }
        std::vector<std::string> gov_ids;
        for (const auto& item : gov_it->second.as_array()) {
            if (!item.is_string()) {
                res.error_stage = "schema";
                res.error_message = "Non-string gov_ids item at entry " + std::to_string(expected_seq) + ".";
                return res;
            }
            gov_ids.push_back(item.as_string());
        }
        if (!is_lower_hex_128(prev_hash) || !is_lower_hex_128(entry_hash)) {
            res.error_stage = "hash_format";
            res.error_message = "Invalid SHA3-512 hex digest format at entry " + std::to_string(expected_seq) + ".";
            return res;
        }
        if (!constant_time_equal({expected_prev, prev_hash})) {
            res.error_stage = "chain_link";
            res.error_message = "Hash-chain discontinuity at entry " + std::to_string(expected_seq) + ".";
            return res;
        }

        auto mac_alg_it = obj.find("mac_alg");
        auto entry_mac_it = obj.find("entry_mac");
        bool entry_has_mac = (mac_alg_it != obj.end() || entry_mac_it != obj.end());
        size_t expected_field_count = entry_has_mac ? 16 : 14;
        if (obj.size() != expected_field_count) {
            res.error_stage = "schema";
            res.error_message = "Unexpected extra or missing fields at entry " + std::to_string(expected_seq) + ".";
            return res;
        }

        CanonicalAuditFields canonical{
            expected_seq,
            ts,
            prev_hash,
            {actor, tool, action, decision, target, gov_ids, dur_it->second.as_int(), detail}};
        JsonObject payload_obj = build_hash_payload_object(canonical);
        std::string computed_hash = compute_entry_hash(payload_obj);
        if (!constant_time_equal({computed_hash, entry_hash})) {
            res.error_stage = "hash_mismatch";
            res.error_message = "SHA3-512 entry_hash mismatch at entry " + std::to_string(expected_seq) + ".";
            return res;
        }

        if (spec.has_key) {
            if (mac_alg_it == obj.end() || !mac_alg_it->second.is_string() ||
                mac_alg_it->second.as_string() != "kmac256-512" || entry_mac_it == obj.end() ||
                !entry_mac_it->second.is_string() || !is_lower_hex_128(entry_mac_it->second.as_string())) {
                res.error_stage = "mac_missing";
                res.error_message =
                    "Missing or invalid KMAC256 authentication tag at entry " + std::to_string(expected_seq) + ".";
                return res;
            }
            payload_obj["entry_hash"] = entry_hash;
            payload_obj["mac_alg"] = "kmac256-512";
            std::string expected_mac = compute_entry_mac(spec.key, payload_obj);
            if (!constant_time_equal({expected_mac, entry_mac_it->second.as_string()})) {
                res.error_stage = "mac_mismatch";
                res.error_message = "KMAC256-512 authentication tag mismatch at entry " + std::to_string(expected_seq) +
                                    " (genesis rewrite or forgery detected).";
                return res;
            }
            saw_mac_field = true;
        } else if (entry_has_mac) {
            res.error_stage = "mac_key_required";
            res.error_message = "Audit ledger entry " + std::to_string(expected_seq) +
                                " is KMAC256-authenticated; supply --audit-key-file to verify.";
            return res;
        }

        expected_prev = entry_hash;
        ++expected_seq;
    }

    res.valid = true;
    res.has_entries = (expected_seq > 1);
    res.authenticated_kmac = spec.has_key && saw_mac_field;
    res.entry_count = expected_seq - 1;
    res.head_hash = expected_prev;
    return res;
}

struct TailInspectSpec {
    int fd = -1;
    std::string key;
    bool has_key = false;
};

ChainInspectResult inspect_audit_tail_for_append(const TailInspectSpec& spec) {
    ChainInspectResult res;
    res.head_hash = genesis_hash();
    struct stat st{};
    if (fstat(spec.fd, &st) != 0) {
        res.error_stage = "io";
        res.error_message = std::string("fstat failed on audit ledger: ") + std::strerror(errno);
        return res;
    }
    if (st.st_size == 0) {
        res.valid = true;
        res.authenticated_kmac = spec.has_key;
        return res;
    }
    off_t file_size = st.st_size;
    off_t start_off = (file_size > static_cast<off_t>(kAuditTailReadWindow))
                          ? (file_size - static_cast<off_t>(kAuditTailReadWindow))
                          : 0;
    if (lseek(spec.fd, start_off, SEEK_SET) < 0) {
        res.error_stage = "io";
        res.error_message = std::string("lseek failed on audit ledger tail: ") + std::strerror(errno);
        return res;
    }
    std::string tail;
    char buf[4096];
    while (tail.size() <= kAuditTailReadWindow) {
        ssize_t n = read(spec.fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            res.error_stage = "io";
            res.error_message = std::string("read failed on audit ledger tail: ") + std::strerror(errno);
            return res;
        }
        if (n == 0) break;
        tail.append(buf, static_cast<size_t>(n));
    }
    if (tail.empty()) {
        res.valid = true;
        res.authenticated_kmac = spec.has_key;
        return res;
    }
    if (tail.back() != '\n') {
        res.error_stage = "truncation";
        res.error_message = "Audit ledger is missing trailing newline (truncated tail detected).";
        return res;
    }
    size_t line_end = tail.size() - 1;
    size_t prev_nl = (line_end == 0) ? std::string::npos : tail.rfind('\n', line_end - 1);
    if (start_off > 0 && prev_nl == std::string::npos) {
        res.error_stage = "parse";
        res.error_message = "Audit ledger tail entry exceeds 64 KiB maximum line size.";
        return res;
    }
    size_t line_start = (prev_nl == std::string::npos) ? 0 : (prev_nl + 1);
    std::string line = tail.substr(line_start, line_end - line_start);
    if (line.empty()) {
        res.error_stage = "parse";
        res.error_message = "Blank trailing line detected in audit ledger.";
        return res;
    }
    JsonValue doc;
    try {
        doc = JsonValue::parse(line);
    } catch (const std::exception& ex) {
        res.error_stage = "parse";
        res.error_message = std::string("Malformed JSON at audit ledger tail: ") + ex.what();
        return res;
    }
    if (!doc.is_object()) {
        res.error_stage = "schema";
        res.error_message = "Audit ledger tail entry is not a JSON object.";
        return res;
    }
    const JsonObject& obj = doc.as_object();
    std::string schema;
    std::string hash_alg;
    std::string ts;
    std::string prev_hash;
    std::string actor;
    std::string tool;
    std::string action;
    std::string decision;
    std::string target;
    std::string detail;
    std::string entry_hash;
    if (!require_string_field(obj, "schema", schema) || schema != "lastelle.audit.v1") {
        res.error_stage = "schema";
        res.error_message = "Invalid or missing schema at audit ledger tail.";
        return res;
    }
    if (!require_string_field(obj, "hash_alg", hash_alg) || hash_alg != "sha3-512") {
        res.error_stage = "algorithm";
        res.error_message = "Unsupported or downgraded hash_alg at audit ledger tail (expected sha3-512).";
        return res;
    }
    auto seq_it = obj.find("seq");
    auto dur_it = obj.find("duration_us");
    auto gov_it = obj.find("gov_ids");
    if (seq_it == obj.end() || !seq_it->second.is_int() || seq_it->second.as_int() < 1 || dur_it == obj.end() ||
        !dur_it->second.is_int() || dur_it->second.as_int() < 0 || gov_it == obj.end() || !gov_it->second.is_array()) {
        res.error_stage = "schema";
        res.error_message = "Missing or invalid seq/duration_us/gov_ids at audit ledger tail.";
        return res;
    }
    int64_t tail_seq = seq_it->second.as_int();
    if (start_off == 0 && prev_nl == std::string::npos && tail_seq != 1) {
        res.error_stage = "sequence";
        res.error_message = "Single-entry audit ledger does not start at seq=1.";
        return res;
    }
    if (!require_string_field(obj, "timestamp_utc", ts) || !require_string_field(obj, "prev_hash", prev_hash) ||
        !require_string_field(obj, "actor", actor) || !require_string_field(obj, "tool", tool) ||
        !require_string_field(obj, "action", action) || !require_string_field(obj, "decision", decision) ||
        !require_string_field(obj, "target", target) || !require_string_field(obj, "detail", detail) ||
        !require_string_field(obj, "entry_hash", entry_hash)) {
        res.error_stage = "schema";
        res.error_message = "Missing required string fields at audit ledger tail.";
        return res;
    }
    std::vector<std::string> gov_ids;
    for (const auto& item : gov_it->second.as_array()) {
        if (!item.is_string()) {
            res.error_stage = "schema";
            res.error_message = "Non-string gov_ids item at audit ledger tail.";
            return res;
        }
        gov_ids.push_back(item.as_string());
    }
    if (!is_lower_hex_128(prev_hash) || !is_lower_hex_128(entry_hash)) {
        res.error_stage = "hash_format";
        res.error_message = "Invalid SHA3-512 hex digest format at audit ledger tail.";
        return res;
    }
    if (start_off == 0 && prev_nl == std::string::npos && !constant_time_equal({genesis_hash(), prev_hash})) {
        res.error_stage = "chain_link";
        res.error_message = "Genesis prev_hash mismatch at audit ledger tail.";
        return res;
    }
    auto mac_alg_it = obj.find("mac_alg");
    auto entry_mac_it = obj.find("entry_mac");
    bool entry_has_mac = (mac_alg_it != obj.end() || entry_mac_it != obj.end());
    size_t expected_field_count = entry_has_mac ? 16 : 14;
    if (obj.size() != expected_field_count) {
        res.error_stage = "schema";
        res.error_message = "Unexpected extra or missing fields at audit ledger tail.";
        return res;
    }
    CanonicalAuditFields canonical{
        tail_seq, ts, prev_hash, {actor, tool, action, decision, target, gov_ids, dur_it->second.as_int(), detail}};
    JsonObject payload_obj = build_hash_payload_object(canonical);
    std::string computed_hash = compute_entry_hash(payload_obj);
    if (!constant_time_equal({computed_hash, entry_hash})) {
        res.error_stage = "hash_mismatch";
        res.error_message = "SHA3-512 entry_hash mismatch at audit ledger tail.";
        return res;
    }
    if (spec.has_key) {
        if (mac_alg_it == obj.end() || !mac_alg_it->second.is_string() ||
            mac_alg_it->second.as_string() != "kmac256-512" || entry_mac_it == obj.end() ||
            !entry_mac_it->second.is_string() || !is_lower_hex_128(entry_mac_it->second.as_string())) {
            res.error_stage = "mac_missing";
            res.error_message = "Missing or invalid KMAC256 authentication tag at audit ledger tail.";
            return res;
        }
        payload_obj["entry_hash"] = entry_hash;
        payload_obj["mac_alg"] = "kmac256-512";
        std::string expected_mac = compute_entry_mac(spec.key, payload_obj);
        if (!constant_time_equal({expected_mac, entry_mac_it->second.as_string()})) {
            res.error_stage = "mac_mismatch";
            res.error_message = "KMAC256-512 authentication tag mismatch at audit ledger tail.";
            return res;
        }
    } else if (entry_has_mac) {
        res.error_stage = "mac_key_required";
        res.error_message = "Audit ledger tail is KMAC256-authenticated; supply --audit-key-file.";
        return res;
    }
    res.valid = true;
    res.has_entries = true;
    res.authenticated_kmac = spec.has_key;
    res.entry_count = tail_seq;
    res.head_hash = entry_hash;
    return res;
}

}

JsonValue AuditVerifyResult::to_json() const {
    JsonObject obj;
    obj["valid"] = valid;
    obj["hash_alg"] = "sha3-512";
    obj["authenticated_kmac"] = authenticated_kmac;
    obj["entry_count"] = entry_count;
    obj["head_hash"] = head_hash;
    obj["error_stage"] = error_stage;
    obj["error_message"] = error_message;
    return JsonValue(std::move(obj));
}

JsonValue TelemetryEvent::to_json() const {
    JsonObject obj;
    obj["schema"] = "lastelle.telemetry.v1";
    obj["timestamp_utc"] = utc_timestamp_now();
    obj["component"] = component;
    obj["mode"] = mode;
    obj["stage"] = stage;
    obj["error_class"] = error_class;
    obj["decision"] = decision;
    obj["tool"] = tool;
    obj["target"] = target;
    JsonArray arr;
    arr.reserve(gov_ids.size());
    for (const auto& id : gov_ids)
        arr.emplace_back(id);
    obj["gov_ids"] = JsonValue(std::move(arr));
    obj["duration_us"] = duration_us;
    obj["message"] = truncate_detail(message);
    return JsonValue(std::move(obj));
}

std::string sha3_512_hex(const std::string& message) {
    std::vector<uint8_t> bytes(message.begin(), message.end());
    auto digest = keccak_sponge(bytes, {kSha3512Rate, 0x06U, kSha3512DigestBytes});
    return bytes_to_hex(digest);
}

std::string kmac256_hex(const KmacInput& input) {
    if (input.output_bytes == 0 || input.output_bytes > 1024) {
        throw std::runtime_error("invalid KMAC256 output length");
    }
    std::vector<uint8_t> cshake_prefix_payload;
    append_encode_string(cshake_prefix_payload, "KMAC");
    append_encode_string(cshake_prefix_payload, input.customization);

    std::vector<uint8_t> encoded_key;
    append_encode_string(encoded_key, input.key);

    std::vector<uint8_t> sponge_in;
    append_bytepad(sponge_in, cshake_prefix_payload, kKmac256Rate);
    append_bytepad(sponge_in, encoded_key, kKmac256Rate);
    sponge_in.insert(sponge_in.end(), input.message.begin(), input.message.end());
    append_right_encode(sponge_in, static_cast<uint64_t>(input.output_bytes) * 8ULL);

    auto digest = keccak_sponge(sponge_in, {kKmac256Rate, 0x04U, input.output_bytes});
    return bytes_to_hex(digest);
}

bool constant_time_equal(const DigestPair& pair) {
    if (pair.expected.size() != pair.actual.size()) return false;
    volatile unsigned char diff = 0;
    for (size_t i = 0; i < pair.expected.size(); ++i) {
        unsigned char delta = static_cast<unsigned char>(pair.expected[i]) ^ static_cast<unsigned char>(pair.actual[i]);
        unsigned char acc = diff;
        acc |= delta;
        diff = acc;
    }
    return diff == 0;
}

std::string utc_timestamp_now() {
    std::time_t now = std::time(nullptr);
    std::tm tm_utc{};
    gmtime_r(&now, &tm_utc);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
    return std::string(buf);
}

int64_t monotonic_now_us() {
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::microseconds>(now).count();
}

std::vector<std::string> extract_gov_ids_from_text(const std::string& text) {
    std::set<std::string> found;
    auto scan_prefix = [&](const std::string& prefix) {
        size_t pos = 0;
        while ((pos = text.find(prefix, pos)) != std::string::npos) {
            size_t end = pos + prefix.size();
            size_t digits = 0;
            while (end < text.size() && std::isdigit(static_cast<unsigned char>(text[end]))) {
                ++end;
                ++digits;
            }
            if (digits == 3) found.insert(text.substr(pos, end - pos));
            pos = end;
        }
    };
    scan_prefix("GOV-");
    scan_prefix("ARCH-");
    return std::vector<std::string>(found.begin(), found.end());
}

FileReadResult read_regular_file_bytes(const std::string& path) {
    FileReadResult result;
    if (path.empty() || path.find('\0') != std::string::npos) return result;
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return result;
    FdGuard guard(fd);
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return result;
    std::string content;
    char buf[4096];
    while (true) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            return result;
        }
        if (n == 0) break;
        content.append(buf, static_cast<size_t>(n));
    }
    result.ok = true;
    result.content = std::move(content);
    return result;
}

std::string load_audit_key_strict(const std::string& key_file_path) {
    FdGuard guard(open_strict_regular_fd(key_file_path, O_RDONLY, 0));
    std::string key = read_all_from_fd({guard.get(), kMaxAuditKeyBytes + 1});
    if (key.size() < kMinAuditKeyBytes) {
        throw std::runtime_error("audit key file must contain at least 32 bytes (256-bit PQ key): " + key_file_path);
    }
    if (key.size() > kMaxAuditKeyBytes) {
        throw std::runtime_error("audit key file exceeds 4096-byte maximum: " + key_file_path);
    }
    return key;
}

void validate_audit_sink(const AuditSinkConfig& config) {
    if (config.log_path.empty()) return;
    std::string key;
    bool has_key = !config.key_file_path.empty();
    if (has_key) key = load_audit_key_strict(config.key_file_path);

    LockedRegularFile locked({config.log_path, O_RDWR | O_CREAT | O_APPEND, 0600, true});
    std::string raw = read_all_from_fd({locked.get(), kMaxAuditLedgerBytes + 1});
    if (raw.size() > kMaxAuditLedgerBytes) {
        throw std::runtime_error("audit ledger exceeds 64 MiB safety limit");
    }
    auto inspected = inspect_audit_chain({raw, key, has_key, true});
    if (!inspected.valid) {
        throw std::runtime_error("audit ledger integrity error (" + inspected.error_stage +
                                 "): " + inspected.error_message);
    }
}

void append_audit_record(const AuditSinkConfig& config, const AuditRecordInput& record) {
    if (config.log_path.empty()) return;
    std::string key;
    bool has_key = !config.key_file_path.empty();
    if (has_key) key = load_audit_key_strict(config.key_file_path);

    LockedRegularFile locked({config.log_path, O_RDWR | O_CREAT | O_APPEND, 0600, true});
    auto inspected = inspect_audit_tail_for_append({locked.get(), key, has_key});
    if (!inspected.valid) {
        throw std::runtime_error("refusing to append to corrupted audit ledger (" + inspected.error_stage +
                                 "): " + inspected.error_message);
    }

    AuditRecordInput sanitized = record;
    sanitized.detail = truncate_detail(sanitized.detail);
    if (sanitized.duration_us < 0) sanitized.duration_us = 0;

    CanonicalAuditFields canonical{inspected.entry_count + 1, utc_timestamp_now(), inspected.head_hash, sanitized};
    JsonObject obj = build_hash_payload_object(canonical);
    std::string entry_hash = compute_entry_hash(obj);
    obj["entry_hash"] = entry_hash;
    if (has_key) {
        obj["mac_alg"] = "kmac256-512";
        std::string mac = compute_entry_mac(key, obj);
        obj["entry_mac"] = mac;
    }

    std::string line = JsonValue(std::move(obj)).dump();
    line.push_back('\n');
    write_all_to_fd(locked.get(), line);
    if (fsync(locked.get()) != 0) {
        throw std::runtime_error(std::string("fsync failed on audit ledger: ") + std::strerror(errno));
    }
}

AuditVerifyResult verify_audit_ledger(const AuditSinkConfig& config) {
    AuditVerifyResult out;
    out.head_hash = genesis_hash();
    try {
        std::string key;
        bool has_key = !config.key_file_path.empty();
        if (has_key) key = load_audit_key_strict(config.key_file_path);

        LockedRegularFile locked({config.log_path, O_RDONLY, 0, false});
        std::string raw = read_all_from_fd({locked.get(), kMaxAuditLedgerBytes + 1});
        if (raw.size() > kMaxAuditLedgerBytes) {
            throw std::runtime_error("audit ledger exceeds 64 MiB safety limit");
        }
        auto inspected = inspect_audit_chain({raw, key, has_key, false});
        out.valid = inspected.valid;
        out.authenticated_kmac = inspected.authenticated_kmac;
        out.entry_count = inspected.entry_count;
        out.head_hash = inspected.head_hash;
        out.error_stage = inspected.error_stage;
        out.error_message = inspected.error_message;
    } catch (const std::exception& ex) {
        out.valid = false;
        out.error_stage = "io";
        out.error_message = ex.what();
    }
    return out;
}

bool emit_telemetry_event(const TelemetrySinkConfig& config, const TelemetryEvent& event, std::string& out_error) {
    if (config.log_path.empty() && !config.emit_stderr) return true;
    std::string line = event.to_json().dump();
    line.push_back('\n');
    if (config.emit_stderr) {
        std::lock_guard<std::mutex> err_lock(telemetry_stderr_mutex());
        std::cerr << line;
        std::cerr.flush();
    }
    if (!config.log_path.empty()) {
        try {
            LockedRegularFile locked({config.log_path, O_WRONLY | O_CREAT | O_APPEND, 0600, true});
            write_all_to_fd(locked.get(), line);
        } catch (const std::exception& ex) {
            out_error = ex.what();
            return false;
        }
    }
    return true;
}

}
