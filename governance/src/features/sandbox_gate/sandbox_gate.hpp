#pragma once

#include "diagnostic.hpp"
#include "policy.hpp"

#include <string>
#include <vector>

namespace lastelle {

struct SandboxConfig {
    std::string workspace_root;
    std::vector<std::string> extra_writable_dirs;
    std::vector<std::string> command_argv;
    std::string sandbox_exec_bin;
    bool allow_network = false;
    bool forward_stdio = true;
};

struct LandlockRule {
    std::string path;
    bool allow_write = false;
};

struct SandboxPlan {
    bool valid = false;
    std::string error_control_id;
    std::string error_message;
    std::string canonical_workspace;
    std::string canonical_tmpdir;
    std::string seatbelt_profile;
    std::vector<LandlockRule> landlock_rules;
    std::vector<std::string> denied_protected_paths;
    bool allow_network = false;
};

struct SandboxExecResult {
    bool launched = false;
    bool exited_normally = false;
    bool sandbox_denied = false;
    int exit_code = 1;
    int term_signal = 0;
    std::string error_control_id;
    std::string error_message;
    std::string stdout_text;
    std::string stderr_text;
};

SandboxPlan build_sandbox_plan(const SandboxConfig& config, const std::string& isolated_tmpdir, const Policy& policy);

SandboxExecResult execute_sandboxed(const SandboxConfig& config, const Policy& policy);

}
