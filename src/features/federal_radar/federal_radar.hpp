#pragma once

#include "domain.hpp"
#include "http_client.hpp"

#include <vector>

namespace brief {

struct FederalFetchOptions {
    int limit = 50;
    long timeout_seconds = 30;
};

std::vector<SamRecord> fetch_diu_solicitations(const FederalFetchOptions& options = {},
                                               const HttpTransportFn& transport = nullptr);

std::vector<SamRecord> fetch_grants_gov_opportunities(const FederalFetchOptions& options = {},
                                                      const HttpTransportFn& transport = nullptr);

}
