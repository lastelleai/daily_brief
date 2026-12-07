#pragma once

#include "domain.hpp"

#include <string>

namespace brief {

struct PitchRequest {
    TrackedRecord record;
    CompanyProfile company;
    RevenueGoals revenue_goals;
    std::string output_root;
    SimpleDate generated_date;
};

struct PitchPackageResult {
    std::string package_dir;
    std::string brief_path;
    std::string outreach_path;
};

PitchPackageResult generate_pitch_package(const PitchRequest& request);

}
