#pragma once

#include "domain.hpp"
#include "http_client.hpp"

#include <optional>
#include <string>
#include <vector>

namespace brief {

struct PrimeSbloEntry {
    std::string canonical_name;
    std::vector<std::string> aliases;
    std::string portal_url;
    std::string sblo_notes;
    std::string sdvosb_priority;
};

struct PrimeFetchOptions {
    int lookback_days = 30;
    int limit = 50;
    long timeout_seconds = 30;
    SimpleDate anchor_date;
    bool has_anchor_date = false;
};

std::string normalize_entity_name(const std::string& raw_name);
std::optional<PrimeSbloEntry> lookup_prime_sblo(const std::string& recipient_name);
std::vector<PrimeRecord> fetch_recent_prime_awards(const TargetingConfig& targeting, const PrimeFetchOptions& options,
                                                   const HttpTransportFn& transport = {});

}
