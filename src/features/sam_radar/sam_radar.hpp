#pragma once

#include "domain.hpp"
#include "http_client.hpp"

#include <string>
#include <vector>

namespace brief {

struct SamFetchOptions {
    std::string api_key;
    int lookback_days = 14;
    int limit_per_naics = 50;
    long timeout_seconds = 30;
    SimpleDate anchor_date;
    bool has_anchor_date = false;
};

std::vector<SamRecord> fetch_sam_opportunities(const TargetingConfig& targeting, const SamFetchOptions& options,
                                               const HttpTransportFn& transport = {});

}
