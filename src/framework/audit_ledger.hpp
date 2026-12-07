#pragma once

#include "json.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace lastelle {

struct AuditRecordInput {
    std::string actor;
    std::string tool;
    std::string action;
    std::string decision;
    std::string target;
    std::vector<std::string> gov_ids;
    int64_t duration_us = 0;
    std::string detail;
};

struct AuditSinkConfig {
    std::string log_path;
    std::string key_file_path;
};

struct AuditVerifyResult {
    bool valid = false;
    bool authenticated_kmac = false;
    int64_t entry_count = 0;
    std::string head_hash;
    std::string error_stage;
    std::string error_message;

    JsonValue to_json() const;
};

struct TelemetryEvent {
    std::string component;
    std::string mode;
    std::string stage;
    std::string error_class;
    std::string decision;
    std::string tool;
    std::string target;
    std::vector<std::string> gov_ids;
    int64_t duration_us = 0;
    std::string message;

    JsonValue to_json() const;
};

struct TelemetrySinkConfig {
    std::string log_path;
    bool emit_stderr = false;
};

struct KmacInput {
    std::string key;
    std::string message;
    std::string customization;
    size_t output_bytes = 64;
};

struct DigestPair {
    std::string expected;
    std::string actual;
};

struct FileReadResult {
    bool ok = false;
    std::string content;
};

std::string sha3_512_hex(const std::string& message);
std::string kmac256_hex(const KmacInput& input);
bool constant_time_equal(const DigestPair& pair);
std::string utc_timestamp_now();
int64_t monotonic_now_us();
std::vector<std::string> extract_gov_ids_from_text(const std::string& text);
FileReadResult read_regular_file_bytes(const std::string& path);
std::string load_audit_key_strict(const std::string& key_file_path);

void validate_audit_sink(const AuditSinkConfig& config);
void append_audit_record(const AuditSinkConfig& config, const AuditRecordInput& record);
AuditVerifyResult verify_audit_ledger(const AuditSinkConfig& config);
bool emit_telemetry_event(const TelemetrySinkConfig& config, const TelemetryEvent& event, std::string& out_error);

}
