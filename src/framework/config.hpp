#pragma once

#include "domain.hpp"

#include <string>

namespace brief {

struct EnvFallback {
    std::string value;
};

AppConfig load_app_config(const std::string& config_path);
std::string read_runtime_env(const std::string& var_name, const EnvFallback& fallback = {});

}
