#include "sandbox_gate.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <set>

extern "C" {
extern char** environ;
}

namespace lastelle {

namespace {

struct ScopedPrivateTempDir {
    std::filesystem::path path;
    ScopedPrivateTempDir() = default;
    ~ScopedPrivateTempDir() {
        if (!path.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
            path.clear();
        }
    }
    ScopedPrivateTempDir(const ScopedPrivateTempDir&) = delete;
    ScopedPrivateTempDir& operator=(const ScopedPrivateTempDir&) = delete;
};

bool has_unsafe_profile_chars(const std::string& s) {
    for (char c : s) {
        if (c == '\0' || c == '\n' || c == '\r') return true;
    }
    return false;
}

std::string escape_sbpl_literal(const std::string& raw) {
    std::string out;
    out.reserve(raw.size() + 4);
    for (char c : raw) {
        if (c == '\\' || c == '"') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

std::string strip_trailing_slashes(std::string p) {
    while (p.size() > 1 && p.back() == '/') {
        p.pop_back();
    }
    return p;
}

bool is_exec_regular_file(const std::filesystem::path& p) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(p, ec) || ec) return false;
    return access(p.c_str(), X_OK) == 0;
}

std::string resolve_executable(const std::string& raw_cmd) {
    if (raw_cmd.empty()) return {};
    if (raw_cmd.find('/') != std::string::npos) {
        if (is_exec_regular_file(raw_cmd)) return raw_cmd;
        return {};
    }
    const char* path_env = std::getenv("PATH");
    if (path_env == nullptr) return {};
    std::string pstr(path_env);
    size_t pos = 0;
    while (pos <= pstr.size()) {
        size_t colon = pstr.find(':', pos);
        std::string dir = (colon == std::string::npos) ? pstr.substr(pos) : pstr.substr(pos, colon - pos);
        if (!dir.empty()) {
            std::filesystem::path cand = std::filesystem::path(dir) / raw_cmd;
            if (is_exec_regular_file(cand)) return cand.string();
        }
        if (colon == std::string::npos) break;
        pos = colon + 1;
    }
    return {};
}

bool create_isolated_sandbox_tmpdir(ScopedPrivateTempDir& out_dir, std::string& err_out) {
    std::error_code ec;
    std::filesystem::path base_tmp = std::filesystem::temp_directory_path(ec);
    if (ec || base_tmp.empty()) {
        err_out = "Unable to resolve temporary directory for kernel sandbox (failing closed).";
        return false;
    }
    std::filesystem::path canon_base = std::filesystem::canonical(base_tmp, ec);
    if (ec || canon_base.empty() || !std::filesystem::is_directory(canon_base, ec) || ec) {
        err_out = "Unable to canonicalize temporary directory for kernel sandbox (failing closed).";
        return false;
    }
    std::string tmpl = (canon_base / "lastelle_sbx_XXXXXX").string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char* created = mkdtemp(buf.data());
    if (created == nullptr) {
        err_out = "Unable to create private 0700 temporary directory for kernel sandbox (failing closed).";
        return false;
    }
    std::filesystem::path canon_created = std::filesystem::canonical(created, ec);
    if (ec || canon_created.empty()) {
        std::filesystem::remove_all(created, ec);
        err_out = "Unable to canonicalize private sandbox temporary directory (failing closed).";
        return false;
    }
    (void)chmod(canon_created.c_str(), 0700);
    out_dir.path = std::move(canon_created);
    return true;
}

#if defined(__APPLE__)
struct QuickProbeResult {
    bool exited_normally = false;
    int exit_code = 1;
};

QuickProbeResult run_quiet_probe(const std::vector<std::string>& argv, const std::filesystem::path& tmp_dir) {
    QuickProbeResult res;
    pid_t pid = fork();
    if (pid < 0) return res;
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        }
        (void)setenv("TMPDIR", tmp_dir.c_str(), 1);
        std::vector<char*> cargs;
        cargs.reserve(argv.size() + 1);
        for (const auto& a : argv)
            cargs.push_back(const_cast<char*>(a.c_str()));
        cargs.push_back(nullptr);
        execv(cargs[0], cargs.data());
        _exit(127);
    }
    int status = 0;
    pid_t waited = -1;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited == pid && WIFEXITED(status)) {
        res.exited_normally = true;
        res.exit_code = WEXITSTATUS(status);
    }
    return res;
}

bool verify_macos_sandbox_exec_identity(const std::string& sbx_bin, const std::filesystem::path& tmp_dir) {
    if (!is_exec_regular_file(sbx_bin) || !is_exec_regular_file("/usr/bin/true")) return false;
    auto allow_probe = run_quiet_probe({sbx_bin, "-p", "(version 1)(allow default)", "/usr/bin/true"}, tmp_dir);
    if (!allow_probe.exited_normally || allow_probe.exit_code != 0) return false;
    auto deny_probe = run_quiet_probe({sbx_bin, "-p", "(version 1)(deny default)", "/usr/bin/true"}, tmp_dir);
    if (deny_probe.exited_normally && deny_probe.exit_code == 0) return false;
    return true;
}
#endif

#if defined(__linux__)
struct LandlockRulesetAttr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
};

struct LandlockPathBeneathAttr {
    uint64_t allowed_access;
    int32_t parent_fd;
} __attribute__((packed));

constexpr long kSysPrctl = 157;
constexpr int kPrSetNoNewPrivs = 38;
#if defined(__x86_64__) || defined(__aarch64__)
constexpr long kSysLandlockCreateRuleset = 444;
constexpr long kSysLandlockAddRule = 445;
constexpr long kSysLandlockRestrictSelf = 446;
#endif
constexpr uint32_t kLandlockRulePathBeneath = 1;
constexpr uint64_t kLandlockReadMask = (1ULL << 0) | (1ULL << 2) | (1ULL << 3);
constexpr uint64_t kLandlockWriteMask = (1ULL << 1) | (1ULL << 4) | (1ULL << 5) | (1ULL << 6) | (1ULL << 7) |
                                        (1ULL << 8) | (1ULL << 9) | (1ULL << 10) | (1ULL << 11) | (1ULL << 12);

bool apply_linux_landlock_in_child(const SandboxPlan& plan) {
#if defined(__x86_64__) || defined(__aarch64__)
    if (syscall(kSysPrctl, kPrSetNoNewPrivs, 1, 0, 0, 0) != 0) return false;
    LandlockRulesetAttr attr{kLandlockReadMask | kLandlockWriteMask, 0};
    int ruleset_fd = static_cast<int>(syscall(kSysLandlockCreateRuleset, &attr, sizeof(uint64_t), 0));
    if (ruleset_fd < 0) return false;

    auto add_path_rule = [&](const char* path_str, uint64_t mask) {
        int pfd = open(path_str, O_PATH | O_CLOEXEC);
        if (pfd < 0) return true;
        LandlockPathBeneathAttr pb{mask, pfd};
        long rc = syscall(kSysLandlockAddRule, ruleset_fd, kLandlockRulePathBeneath, &pb, 0);
        close(pfd);
        return rc == 0;
    };

    if (!add_path_rule("/", kLandlockReadMask)) {
        close(ruleset_fd);
        return false;
    }
    for (const auto& rule : plan.landlock_rules) {
        uint64_t mask = rule.allow_write ? (kLandlockReadMask | kLandlockWriteMask) : kLandlockReadMask;
        if (!add_path_rule(rule.path.c_str(), mask)) {
            close(ruleset_fd);
            return false;
        }
    }
    long rrc = syscall(kSysLandlockRestrictSelf, ruleset_fd, 0);
    close(ruleset_fd);
    return rrc == 0;
#else
    (void)plan;
    return false;
#endif
}
#endif

constexpr size_t kMaxSandboxCaptureBytes = size_t{4} * 1024 * 1024;

void scrub_dangerous_sandbox_env() {
    static const char* kBlockedEnvVars[] = {"DYLD_INSERT_LIBRARIES",
                                            "DYLD_LIBRARY_PATH",
                                            "DYLD_FRAMEWORK_PATH",
                                            "DYLD_FALLBACK_LIBRARY_PATH",
                                            "DYLD_FORCE_FLAT_NAMESPACE",
                                            "LD_PRELOAD",
                                            "LD_LIBRARY_PATH",
                                            "BASH_ENV",
                                            "ENV",
                                            "ZDOTDIR",
                                            "GIT_CONFIG",
                                            "GIT_CONFIG_GLOBAL",
                                            "GIT_CONFIG_SYSTEM",
                                            "GIT_CONFIG_NOSYSTEM",
                                            "GIT_CONFIG_PARAMETERS",
                                            "GIT_CONFIG_COUNT",
                                            "GIT_EXEC_PATH",
                                            "GIT_TEMPLATE_DIR",
                                            "GIT_SSH_COMMAND",
                                            "GIT_DIR",
                                            "GIT_WORK_TREE",
                                            "GIT_INDEX_FILE",
                                            "GIT_EXTERNAL_DIFF",
                                            "GIT_PAGER",
                                            "GIT_EDITOR",
                                            "PYTHONSTARTUP",
                                            "PYTHONPATH",
                                            "NODE_OPTIONS",
                                            "PERL5OPT",
                                            "RUBYOPT"};
    for (const char* var_name : kBlockedEnvVars) {
        (void)unsetenv(var_name);
    }
    if (environ != nullptr) {
        std::vector<std::string> prefixed;
        for (char** ep = environ; *ep != nullptr; ++ep) {
            std::string entry(*ep);
            size_t eq = entry.find('=');
            std::string key = (eq == std::string::npos) ? entry : entry.substr(0, eq);
            if (key.rfind("DYLD_", 0) == 0 || key.rfind("LD_", 0) == 0 || key.rfind("GIT_CONFIG_", 0) == 0 ||
                key.rfind("BASH_FUNC_", 0) == 0) {
                prefixed.push_back(std::move(key));
            }
        }
        for (const auto& key : prefixed) {
            (void)unsetenv(key.c_str());
        }
    }
}

std::string to_lower_copy(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool output_indicates_sandbox_denial(const std::string& stderr_text) {
    std::string low = to_lower_copy(stderr_text);
    return low.find("operation not permitted") != std::string::npos ||
           low.find("permission denied") != std::string::npos || low.find("sandbox-exec:") != std::string::npos ||
           low.find("read-only file system") != std::string::npos;
}

}

SandboxPlan build_sandbox_plan(const SandboxConfig& config, const std::string& isolated_tmpdir, const Policy& policy) {
    SandboxPlan plan;
    plan.allow_network = config.allow_network;

    if (config.workspace_root.empty() || has_unsafe_profile_chars(config.workspace_root)) {
        plan.error_control_id = "GOV-014";
        plan.error_message = "Sandbox workspace_root is empty or contains invalid characters (failing closed).";
        return plan;
    }

    std::error_code ec;
    std::filesystem::path ws_raw(config.workspace_root);
    if (!std::filesystem::exists(ws_raw, ec) || ec || !std::filesystem::is_directory(ws_raw, ec) || ec) {
        plan.error_control_id = "GOV-014";
        plan.error_message =
            "Sandbox workspace_root does not exist or is not a directory (failing closed): " + config.workspace_root;
        return plan;
    }
    std::filesystem::path ws_canon = std::filesystem::canonical(ws_raw, ec);
    if (ec || ws_canon.empty()) {
        plan.error_control_id = "GOV-014";
        plan.error_message = "Unable to canonicalize sandbox workspace_root (failing closed): " + config.workspace_root;
        return plan;
    }
    std::string ws_str = strip_trailing_slashes(ws_canon.string());
    if (ws_str.empty() || ws_str == "/" || has_unsafe_profile_chars(ws_str)) {
        plan.error_control_id = "GOV-001";
        plan.error_message = "Refusing to sandbox filesystem root '/' as writable workspace (failing closed).";
        return plan;
    }
    plan.canonical_workspace = ws_str;

    if (isolated_tmpdir.empty() || has_unsafe_profile_chars(isolated_tmpdir)) {
        plan.error_control_id = "GOV-014";
        plan.error_message = "Sandbox isolated_tmpdir is empty or invalid (failing closed).";
        return plan;
    }
    std::filesystem::path tmp_canon = std::filesystem::canonical(isolated_tmpdir, ec);
    if (ec || tmp_canon.empty() || !std::filesystem::is_directory(tmp_canon, ec) || ec) {
        plan.error_control_id = "GOV-014";
        plan.error_message = "Sandbox isolated_tmpdir does not exist or cannot be canonicalized (failing closed).";
        return plan;
    }
    std::string tmp_str = strip_trailing_slashes(tmp_canon.string());
    if (tmp_str == "/" || has_unsafe_profile_chars(tmp_str)) {
        plan.error_control_id = "GOV-014";
        plan.error_message = "Invalid canonical sandbox temporary directory (failing closed).";
        return plan;
    }
    plan.canonical_tmpdir = tmp_str;

    std::vector<std::string> writable_dirs = {ws_str, tmp_str};
    for (const auto& extra : config.extra_writable_dirs) {
        if (extra.empty() || has_unsafe_profile_chars(extra)) {
            plan.error_control_id = "GOV-014";
            plan.error_message = "Invalid extra writable directory in sandbox config (failing closed).";
            return plan;
        }
        std::filesystem::path ex_canon = std::filesystem::canonical(extra, ec);
        if (ec || ex_canon.empty() || !std::filesystem::is_directory(ex_canon, ec) || ec) {
            plan.error_control_id = "GOV-014";
            plan.error_message = "Extra writable directory does not exist (failing closed): " + extra;
            return plan;
        }
        std::string ex_str = strip_trailing_slashes(ex_canon.string());
        if (ex_str == "/") {
            plan.error_control_id = "GOV-001";
            plan.error_message = "Refusing '/' in extra_writable_dirs (failing closed).";
            return plan;
        }
        writable_dirs.push_back(ex_str);
    }

    struct ProtectedEntry {
        std::string abs_path;
        bool is_subpath = false;
    };
    std::vector<ProtectedEntry> protected_entries;
    std::set<std::string> seen_protected;
    auto add_protected = [&](const std::filesystem::path& p, bool is_sub) {
        std::string norm = strip_trailing_slashes(p.lexically_normal().string());
        if (!norm.empty() && seen_protected.insert(norm).second) {
            protected_entries.push_back({norm, is_sub});
            plan.denied_protected_paths.push_back(norm);
        }
        std::error_code wc_ec;
        if (std::filesystem::exists(p, wc_ec) && !wc_ec) {
            std::filesystem::path real_p = std::filesystem::canonical(p, wc_ec);
            if (!wc_ec && !real_p.empty()) {
                std::string real_str = strip_trailing_slashes(real_p.string());
                if (!real_str.empty() && seen_protected.insert(real_str).second) {
                    protected_entries.push_back({real_str, is_sub});
                    plan.denied_protected_paths.push_back(real_str);
                }
            }
        }
    };

    for (const auto& prefix : policy.protected_path_prefixes) {
        std::string rel = strip_trailing_slashes(prefix);
        if (!rel.empty()) add_protected(ws_canon / rel, true);
    }
    for (const auto& exact : policy.protected_exact_files) {
        if (!exact.empty()) add_protected(ws_canon / exact, false);
    }
    for (const char* tool_cfg :
         {".clang-tidy", ".clang-format", "_clang-format", ".clang-format-ignore", ".git/config"}) {
        add_protected(ws_canon / tool_cfg, false);
    }

    std::string sbpl = "(version 1)\n(allow default)\n";
    if (!config.allow_network) {
        sbpl += "(deny network*)\n";
    }
    sbpl += "(deny file-write*)\n";
    sbpl += "(allow file-write*\n";
    sbpl += "  (literal \"/dev/null\")\n";
    sbpl += "  (literal \"/dev/zero\")\n";
    sbpl += "  (literal \"/dev/tty\")\n";
    sbpl += "  (literal \"/dev/dtracehelper\")\n";
    for (const auto& wd : writable_dirs) {
        sbpl += "  (subpath \"" + escape_sbpl_literal(wd) + "\")\n";
    }
    sbpl += ")\n";
    if (!protected_entries.empty()) {
        sbpl += "(deny file-write*\n";
        for (const auto& pe : protected_entries) {
            sbpl += "  (";
            sbpl += pe.is_subpath ? "subpath" : "literal";
            sbpl += " \"" + escape_sbpl_literal(pe.abs_path) + "\")\n";
        }
        sbpl += "  (regex #\"/(\\.clang-tidy|\\.clang-format|_clang-format|\\.clang-format-ignore)$\")\n";
        sbpl += ")\n";
    }
    plan.seatbelt_profile = std::move(sbpl);

    std::set<std::string> protected_top_names;
    for (const auto& prefix : policy.protected_path_prefixes) {
        std::string rel = strip_trailing_slashes(prefix);
        size_t sl = rel.find('/');
        protected_top_names.insert(sl == std::string::npos ? rel : rel.substr(0, sl));
    }
    for (const auto& exact : policy.protected_exact_files) {
        protected_top_names.insert(exact);
    }
    protected_top_names.insert(".clang-tidy");
    protected_top_names.insert(".clang-format");
    protected_top_names.insert("_clang-format");
    protected_top_names.insert(".clang-format-ignore");

    plan.landlock_rules.push_back({tmp_str, true});
    std::filesystem::directory_iterator dit(ws_canon, ec);
    if (!ec) {
        for (const auto& entry : dit) {
            std::string fname = entry.path().filename().string();
            bool is_prot = protected_top_names.count(fname) > 0;
            plan.landlock_rules.push_back({entry.path().string(), !is_prot});
        }
        std::sort(plan.landlock_rules.begin(), plan.landlock_rules.end(),
                  [](const LandlockRule& a, const LandlockRule& b) { return a.path < b.path; });
    }

    plan.valid = true;
    return plan;
}

SandboxExecResult execute_sandboxed(const SandboxConfig& config, const Policy& policy) {
    SandboxExecResult res;
    if (config.command_argv.empty() || config.command_argv[0].empty()) {
        res.error_control_id = "GOV-014";
        res.error_message = "Empty command_argv passed to kernel sandbox (failing closed).";
        return res;
    }

    std::string resolved_prog = resolve_executable(config.command_argv[0]);
    if (resolved_prog.empty()) {
        res.error_control_id = "GOV-014";
        res.error_message =
            "Sandbox target executable not found or not executable (failing closed): " + config.command_argv[0];
        return res;
    }

    ScopedPrivateTempDir isolated_tmp;
    std::string tmp_err;
    if (!create_isolated_sandbox_tmpdir(isolated_tmp, tmp_err)) {
        res.error_control_id = "GOV-014";
        res.error_message = tmp_err;
        return res;
    }

    SandboxPlan plan = build_sandbox_plan(config, isolated_tmp.path.string(), policy);
    if (!plan.valid) {
        res.error_control_id = plan.error_control_id;
        res.error_message = plan.error_message;
        return res;
    }

#if defined(__APPLE__)
    std::string sbx_bin = config.sandbox_exec_bin.empty() ? "/usr/bin/sandbox-exec" : config.sandbox_exec_bin;
    if (!verify_macos_sandbox_exec_identity(sbx_bin, isolated_tmp.path)) {
        res.error_control_id = "GOV-014";
        res.error_message =
            "macOS Seatbelt binary failed executable or allow/deny kernel canary verification (failing closed): " +
            sbx_bin;
        return res;
    }
    std::vector<std::string> exec_argv = {sbx_bin, "-p", plan.seatbelt_profile, resolved_prog};
    for (size_t i = 1; i < config.command_argv.size(); ++i) {
        exec_argv.push_back(config.command_argv[i]);
    }
#elif defined(__linux__)
    if (!config.sandbox_exec_bin.empty() && !is_exec_regular_file(config.sandbox_exec_bin)) {
        res.error_control_id = "GOV-014";
        res.error_message = "Explicit sandbox helper binary invalid on Linux (failing closed).";
        return res;
    }
    std::vector<std::string> exec_argv = {resolved_prog};
    for (size_t i = 1; i < config.command_argv.size(); ++i) {
        exec_argv.push_back(config.command_argv[i]);
    }
#else
    res.error_control_id = "GOV-014";
    res.error_message = "No supported OS kernel sandbox backend on this platform (failing closed).";
    return res;
#endif

    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (pipe(out_pipe) != 0) {
        res.error_control_id = "GOV-014";
        res.error_message = "pipe(stdout) failed before sandbox fork (failing closed).";
        return res;
    }
    if (pipe(err_pipe) != 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        res.error_control_id = "GOV-014";
        res.error_message = "pipe(stderr) failed before sandbox fork (failing closed).";
        return res;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[0]);
        close(err_pipe[1]);
        res.error_control_id = "GOV-014";
        res.error_message = "fork() failed for kernel sandbox execution (failing closed).";
        return res;
    }

    if (pid == 0) {
        close(out_pipe[0]);
        close(err_pipe[0]);
        if (dup2(out_pipe[1], STDOUT_FILENO) < 0 || dup2(err_pipe[1], STDERR_FILENO) < 0) _exit(126);
        close(out_pipe[1]);
        close(err_pipe[1]);
        if (chdir(plan.canonical_workspace.c_str()) != 0) _exit(126);
        scrub_dangerous_sandbox_env();
        if (setenv("TMPDIR", plan.canonical_tmpdir.c_str(), 1) != 0) _exit(126);
#if defined(__linux__)
        if (!apply_linux_landlock_in_child(plan)) _exit(126);
#endif
        std::vector<char*> cargs;
        cargs.reserve(exec_argv.size() + 1);
        for (const auto& a : exec_argv) {
            cargs.push_back(const_cast<char*>(a.c_str()));
        }
        cargs.push_back(nullptr);
        execv(cargs[0], cargs.data());
        _exit(127);
    }

    res.launched = true;
    close(out_pipe[1]);
    close(err_pipe[1]);

    pollfd fds[2]{};
    fds[0].fd = out_pipe[0];
    fds[0].events = POLLIN;
    fds[1].fd = err_pipe[0];
    fds[1].events = POLLIN;
    int open_count = 2;
    char buf[4096];
    while (open_count > 0) {
        int prc = poll(fds, 2, -1);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int idx = 0; idx < 2; ++idx) {
            if (fds[idx].fd < 0) continue;
            if ((fds[idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                ssize_t n = read(fds[idx].fd, buf, sizeof(buf));
                if (n > 0) {
                    size_t chunk_len = static_cast<size_t>(n);
                    if (idx == 0) {
                        if (res.stdout_text.size() < kMaxSandboxCaptureBytes) {
                            size_t take = std::min(chunk_len, kMaxSandboxCaptureBytes - res.stdout_text.size());
                            res.stdout_text.append(buf, take);
                        }
                        if (config.forward_stdio) (void)write(STDOUT_FILENO, buf, chunk_len);
                    } else {
                        if (res.stderr_text.size() < kMaxSandboxCaptureBytes) {
                            size_t take = std::min(chunk_len, kMaxSandboxCaptureBytes - res.stderr_text.size());
                            res.stderr_text.append(buf, take);
                        }
                        if (config.forward_stdio) (void)write(STDERR_FILENO, buf, chunk_len);
                    }
                } else if (n == 0 || errno != EINTR) {
                    close(fds[idx].fd);
                    fds[idx].fd = -1;
                    --open_count;
                }
            }
        }
    }
    if (fds[0].fd >= 0) close(fds[0].fd);
    if (fds[1].fd >= 0) close(fds[1].fd);

    int status = 0;
    pid_t waited = -1;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);

    if (waited == pid && WIFEXITED(status)) {
        res.exited_normally = true;
        res.exit_code = WEXITSTATUS(status);
    } else if (waited == pid && WIFSIGNALED(status)) {
        res.exited_normally = false;
        res.term_signal = WTERMSIG(status);
        res.exit_code = 128 + res.term_signal;
    }

    if (res.exit_code != 0) {
        if (output_indicates_sandbox_denial(res.stderr_text)) {
            res.sandbox_denied = true;
            res.error_control_id = "GOV-013";
            res.error_message = "Kernel sandbox blocked unauthorized filesystem or network operation.";
        } else if (!res.exited_normally && res.term_signal != 0) {
            res.error_control_id = "GOV-014";
            res.error_message = "Sandboxed command terminated by signal " + std::to_string(res.term_signal) + ".";
        } else {
            res.error_control_id = "GOV-014";
            res.error_message = "Sandboxed command exited non-zero (" + std::to_string(res.exit_code) + ").";
        }
    }

    return res;
}

}
