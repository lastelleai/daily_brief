#include "static_analysis_gate.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>

namespace lastelle {

namespace {

struct ToolLookup {
    std::string explicit_path;
    std::vector<std::string> preferred_abs;
    std::string fallback_name;
};

struct ExecResult {
    int exit_code = 1;
    bool signaled = false;
    bool spawn_failed = false;
    std::string output;
};

struct CollectedSources {
    std::set<std::filesystem::path> tus;
    std::set<std::filesystem::path> headers;
};

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool is_translation_unit(const std::filesystem::path& p) {
    std::string ext = to_lower_ascii(p.extension().string());
    return ext == ".c" || ext == ".cc" || ext == ".cpp" || ext == ".cxx";
}

bool is_header_file(const std::filesystem::path& p) {
    std::string ext = to_lower_ascii(p.extension().string());
    return ext == ".h" || ext == ".hh" || ext == ".hpp" || ext == ".hxx" || ext == ".inl" || ext == ".ipp" ||
           ext == ".tpp";
}

bool is_inline_impl_header(const std::filesystem::path& p) {
    std::string ext = to_lower_ascii(p.extension().string());
    return ext == ".inl" || ext == ".ipp" || ext == ".tpp";
}

bool is_executable_file(const std::filesystem::path& p) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(p, ec) || ec) return false;
    return access(p.c_str(), X_OK) == 0;
}

std::string resolve_tool_binary(const ToolLookup& spec) {
    if (!spec.explicit_path.empty()) {
        if (is_executable_file(spec.explicit_path)) return spec.explicit_path;
        return {};
    }
    for (const auto& candidate : spec.preferred_abs) {
        if (is_executable_file(candidate)) return candidate;
    }
    const char* path_env = std::getenv("PATH");
    if (!path_env) return {};
    std::istringstream iss(path_env);
    std::string dir;
    while (std::getline(iss, dir, ':')) {
        if (dir.empty()) continue;
        std::filesystem::path candidate = std::filesystem::path(dir) / spec.fallback_name;
        if (is_executable_file(candidate)) return candidate.string();
    }
    return {};
}

bool has_multiple_hardlinks(const std::filesystem::path& p, bool& stat_failed) {
    struct stat st{};
    if (lstat(p.c_str(), &st) != 0) {
        stat_failed = true;
        return false;
    }
    stat_failed = false;
    return st.st_nlink > 1;
}

ExecResult run_exec_capture(const std::vector<std::string>& argv,
                            const std::filesystem::path* tmpdir_override = nullptr) {
    ExecResult res;
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        res.spawn_failed = true;
        return res;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        res.spawn_failed = true;
        return res;
    }
    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0 || dup2(pipefd[1], STDERR_FILENO) < 0) _exit(126);
        close(pipefd[1]);
        if (tmpdir_override != nullptr && !tmpdir_override->empty()) {
            if (setenv("TMPDIR", tmpdir_override->c_str(), 1) != 0) _exit(126);
        }
        std::vector<char*> cargs;
        cargs.reserve(argv.size() + 1);
        for (const auto& arg : argv) {
            cargs.push_back(const_cast<char*>(arg.c_str()));
        }
        cargs.push_back(nullptr);
        execv(cargs[0], cargs.data());
        _exit(127);
    }
    close(pipefd[1]);
    char buf[4096];
    while (true) {
        ssize_t n = read(pipefd[0], buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            res.spawn_failed = true;
            break;
        }
        if (n == 0) break;
        res.output.append(buf, static_cast<size_t>(n));
    }
    close(pipefd[0]);
    int status = 0;
    pid_t waited = -1;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0) {
        res.spawn_failed = true;
        return res;
    }
    if (WIFEXITED(status)) {
        res.exit_code = WEXITSTATUS(status);
    } else {
        res.signaled = true;
        res.exit_code = 1;
    }
    return res;
}

bool verify_tool_version_marker(const std::string& bin_path, const char* required_marker,
                                const std::filesystem::path& isolated_tmp) {
    ExecResult res = run_exec_capture({bin_path, "--version"}, &isolated_tmp);
    if (res.spawn_failed || res.signaled || res.exit_code != 0) return false;
    return res.output.find(required_marker) != std::string::npos;
}

std::string trim_whitespace(std::string s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())))
        s.pop_back();
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start])))
        ++start;
    return s.substr(start);
}

std::string resolve_sdk_path(const std::string& explicit_sdk, const std::filesystem::path& isolated_tmp) {
    std::error_code ec;
    if (!explicit_sdk.empty()) {
        if (std::filesystem::is_directory(explicit_sdk, ec) && !ec) return explicit_sdk;
        return {};
    }
    if (!is_executable_file("/usr/bin/xcrun")) return {};
    ExecResult res = run_exec_capture({"/usr/bin/xcrun", "--show-sdk-path"}, &isolated_tmp);
    if (res.spawn_failed || res.signaled || res.exit_code != 0) return {};
    std::string sdk = trim_whitespace(res.output);
    if (sdk.empty()) return {};
    if (!std::filesystem::is_directory(sdk, ec) || ec) return {};
    return sdk;
}

std::string regex_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() * 2);
    for (char c : s) {
        if (c == '\\' || c == '^' || c == '$' || c == '.' || c == '|' || c == '?' || c == '*' || c == '+' || c == '(' ||
            c == ')' || c == '[' || c == ']' || c == '{' || c == '}') {
            out.push_back('\\');
        }
        out.push_back(c);
    }
    return out;
}

struct ScopedTempFile {
    std::filesystem::path path;
    ScopedTempFile() = default;
    explicit ScopedTempFile(std::filesystem::path p) : path(std::move(p)) {}
    ScopedTempFile(const ScopedTempFile&) = delete;
    ScopedTempFile& operator=(const ScopedTempFile&) = delete;
    ScopedTempFile(ScopedTempFile&& other) noexcept : path(std::move(other.path)) { other.path.clear(); }
    ScopedTempFile& operator=(ScopedTempFile&& other) noexcept {
        if (this != &other) {
            cleanup();
            path = std::move(other.path);
            other.path.clear();
        }
        return *this;
    }
    ~ScopedTempFile() { cleanup(); }

  private:
    void cleanup() {
        if (!path.empty()) {
            std::error_code ec;
            std::filesystem::remove(path, ec);
            path.clear();
        }
    }
};

struct ScopedTempDir {
    std::filesystem::path path;
    ScopedTempDir() = default;
    explicit ScopedTempDir(std::filesystem::path p) : path(std::move(p)) {}
    ScopedTempDir(const ScopedTempDir&) = delete;
    ScopedTempDir& operator=(const ScopedTempDir&) = delete;
    ScopedTempDir(ScopedTempDir&& other) noexcept : path(std::move(other.path)) { other.path.clear(); }
    ScopedTempDir& operator=(ScopedTempDir&& other) noexcept {
        if (this != &other) {
            cleanup();
            path = std::move(other.path);
            other.path.clear();
        }
        return *this;
    }
    ~ScopedTempDir() { cleanup(); }

  private:
    void cleanup() {
        if (!path.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
            path.clear();
        }
    }
};

struct CanaryExpectation {
    std::string loc_prefix;
    const char* check_tag = "";
};

bool resolve_canonical_temp_dir(std::filesystem::path& out_dir) {
    std::error_code ec;
    std::filesystem::path raw_tmp = std::filesystem::temp_directory_path(ec);
    if (ec || raw_tmp.empty()) return false;
    std::filesystem::path canonical_tmp = std::filesystem::canonical(raw_tmp, ec);
    if (ec || canonical_tmp.empty()) return false;
    if (!std::filesystem::is_directory(canonical_tmp, ec) || ec) return false;
    out_dir = std::move(canonical_tmp);
    return true;
}

bool create_private_temp_dir(const std::filesystem::path& parent_dir, const char* prefix, ScopedTempDir& out_dir) {
    std::string tmpl = (parent_dir / (std::string(prefix) + "_XXXXXX")).string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char* created = mkdtemp(buf.data());
    if (created == nullptr) return false;
    std::filesystem::path created_path(created);
    std::error_code ec;
    std::filesystem::path canonical_path = std::filesystem::canonical(created_path, ec);
    if (ec || canonical_path.empty() || !std::filesystem::is_directory(canonical_path, ec) || ec) {
        std::filesystem::remove_all(created_path, ec);
        return false;
    }
    out_dir = ScopedTempDir(std::move(canonical_path));
    return true;
}

bool write_file_exclusive_strict(const std::filesystem::path& p, const std::string& content) {
    int fd = open(p.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, S_IRUSR | S_IWUSR);
    if (fd < 0) return false;
    size_t offset = 0;
    bool ok = true;
    while (offset < content.size()) {
        ssize_t n = write(fd, content.data() + offset, content.size() - offset);
        if (n < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        if (n == 0) {
            ok = false;
            break;
        }
        offset += static_cast<size_t>(n);
    }
    if (ok) {
        struct stat st{};
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
            static_cast<unsigned long long>(st.st_size) != static_cast<unsigned long long>(content.size())) {
            ok = false;
        }
    }
    if (close(fd) != 0) {
        ok = false;
    }
    if (!ok) {
        std::error_code ec;
        std::filesystem::remove(p, ec);
    }
    return ok;
}

constexpr const char* kClangAnalyzerExtraPackages =
    "-analyzer-checker=security,optin,nullability,valist,fuchsia,webkit";

unsigned long long next_canary_sequence() {
    static std::atomic<unsigned long long> seq{0};
    return seq.fetch_add(1ULL, std::memory_order_relaxed) + 1ULL;
}

bool output_has_canary_diagnostic(const std::string& output, const CanaryExpectation& expected) {
    std::istringstream iss(output);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.find(expected.loc_prefix) != std::string::npos && line.find("error:") != std::string::npos &&
            line.find(expected.check_tag) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool verify_clang_analyzer_identity(const std::string& bin_path, const std::filesystem::path& tmp_dir) {
    if (!verify_tool_version_marker(bin_path, "clang version", tmp_dir)) return false;

    ScopedTempDir canary_dir;
    if (!create_private_temp_dir(tmp_dir, "lastelle_csa_canary", canary_dir)) return false;

    const unsigned long long canary_seq = next_canary_sequence();
    const std::string suffix = std::to_string(getpid()) + "_" + std::to_string(canary_seq);
    std::filesystem::path list_plist = canary_dir.path / ("lastelle_csa_list_" + suffix + ".plist");

    ExecResult list_res =
        run_exec_capture({bin_path, "-std=c++20", "--analyze", "-Xanalyzer", kClangAnalyzerExtraPackages, "-Xanalyzer",
                          "-analyzer-list-enabled-checkers", "-x", "c++", "/dev/null", "-o", list_plist.string()},
                         &canary_dir.path);
    if (list_res.spawn_failed || list_res.signaled || list_res.exit_code != 0) return false;

    std::istringstream iss(list_res.output);
    std::string line;
    bool saw_header = false;
    std::set<std::string> enabled_checkers;
    while (std::getline(iss, line)) {
        std::string trimmed = trim_whitespace(line);
        if (trimmed.empty()) continue;
        if (!saw_header) {
            if (trimmed == "OVERVIEW: Clang Static Analyzer Enabled Checkers List") {
                saw_header = true;
            }
            continue;
        }
        enabled_checkers.insert(std::move(trimmed));
    }
    if (!saw_header) return false;

    for (const char* required_checker :
         {"core.NullDereference", "cplusplus.NewDeleteLeaks", "deadcode.DeadStores", "unix.Malloc",
          "security.FloatLoopCounter", "security.insecureAPI.strcpy", "optin.cplusplus.UninitializedObject",
          "optin.core.EnumCastOutOfRange", "nullability.NullableDereferenced", "valist.Uninitialized",
          "fuchsia.HandleChecker", "webkit.UncountedLambdaCapturesChecker", "alpha.security.taint.TaintPropagation"}) {
        if (enabled_checkers.find(required_checker) == enabled_checkers.end()) return false;
    }

    const size_t pad_lines = static_cast<size_t>((static_cast<unsigned long long>(getpid()) + canary_seq) % 5ULL) + 1U;

    std::string bad_src(pad_lines, '\n');
    bad_src += "int lastelle_csa_canary_bad(int n) {\n"
               "    int acc = 0;\n"
               "    for (float x = 0.0f; x < 1.0f; x += 0.5f) {\n"
               "        acc += 1;\n"
               "    }\n"
               "    const int* p = nullptr;\n"
               "    if (n == 7) return *p;\n"
               "    return acc;\n"
               "}\n";

    std::filesystem::path bad_path = canary_dir.path / ("lastelle_csa_canary_bad_" + suffix + ".cpp");
    if (!write_file_exclusive_strict(bad_path, bad_src)) return false;
    ScopedTempFile bad_canary(bad_path);

    std::filesystem::path ok_path = canary_dir.path / ("lastelle_csa_canary_ok_" + suffix + ".cpp");
    if (!write_file_exclusive_strict(ok_path, "int lastelle_csa_canary_ok(int value) { return value + 1; }\n")) {
        return false;
    }
    ScopedTempFile ok_canary(ok_path);

    std::filesystem::path ok_plist = canary_dir.path / ("lastelle_csa_ok_" + suffix + ".plist");
    std::filesystem::path bad_plist = canary_dir.path / ("lastelle_csa_bad_" + suffix + ".plist");

    auto check_ok_canary = [&]() {
        ExecResult ok_res =
            run_exec_capture({bin_path, "-std=c++20", "--analyze", "-Xanalyzer", kClangAnalyzerExtraPackages,
                              "-Xanalyzer", "-analyzer-output=text", "-Xanalyzer", "-analyzer-werror", "-Wall",
                              "-Wextra", "-Werror", "-pedantic", "-o", ok_plist.string(), ok_canary.path.string()},
                             &canary_dir.path);
        if (ok_res.spawn_failed || ok_res.signaled || ok_res.exit_code != 0) return false;
        return ok_res.output.find("error:") == std::string::npos && ok_res.output.find("warning:") == std::string::npos;
    };

    pid_t ok_pid = fork();
    if (ok_pid == 0) {
        _exit(check_ok_canary() ? 0 : 1);
    }

    ExecResult bad_res =
        run_exec_capture({bin_path, "-std=c++20", "--analyze", "-Xanalyzer", kClangAnalyzerExtraPackages, "-Xanalyzer",
                          "-analyzer-output=text", "-Xanalyzer", "-analyzer-werror", "-Wall", "-Wextra", "-Werror",
                          "-pedantic", "-o", bad_plist.string(), bad_canary.path.string()},
                         &canary_dir.path);
    const std::string bad_path_str = bad_canary.path.string();
    bool bad_ok =
        !bad_res.spawn_failed && !bad_res.signaled && bad_res.exit_code != 0 &&
        output_has_canary_diagnostic(bad_res.output, {bad_path_str + ":" + std::to_string(pad_lines + 3) + ":",
                                                      "[security.FloatLoopCounter]"}) &&
        output_has_canary_diagnostic(
            bad_res.output, {bad_path_str + ":" + std::to_string(pad_lines + 7) + ":", "[core.NullDereference]"});

    bool ok_passed = false;
    if (ok_pid > 0) {
        int status = 0;
        pid_t waited = -1;
        do {
            waited = waitpid(ok_pid, &status, 0);
        } while (waited < 0 && errno == EINTR);
        ok_passed = (waited == ok_pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    } else {
        ok_passed = check_ok_canary();
    }
    return bad_ok && ok_passed;
}

bool verify_clang_tidy_identity(const std::string& bin_path, const std::filesystem::path& tmp_dir) {
    if (!verify_tool_version_marker(bin_path, "LLVM version", tmp_dir)) return false;
    std::string checks_arg = "--checks=" + canonical_clang_tidy_checks();
    ExecResult list_res = run_exec_capture({bin_path, "--config={}", checks_arg, "--list-checks"}, &tmp_dir);
    if (list_res.spawn_failed || list_res.signaled || list_res.exit_code != 0) return false;

    std::istringstream iss(list_res.output);
    std::string line;
    bool saw_header = false;
    std::set<std::string> enabled_checks;
    while (std::getline(iss, line)) {
        std::string trimmed = trim_whitespace(line);
        if (trimmed.empty()) continue;
        if (!saw_header) {
            if (trimmed != "Enabled checks:") return false;
            saw_header = true;
            continue;
        }
        enabled_checks.insert(std::move(trimmed));
    }
    if (!saw_header) return false;

    for (const char* required_check :
         {"bugprone-easily-swappable-parameters", "bugprone-empty-catch", "performance-for-range-copy",
          "misc-unused-parameters", "modernize-use-nullptr"}) {
        if (enabled_checks.find(required_check) == enabled_checks.end()) return false;
    }

    ScopedTempDir canary_dir;
    if (!create_private_temp_dir(tmp_dir, "lastelle_tidy_canary", canary_dir)) return false;

    const unsigned long long canary_seq = next_canary_sequence();
    const std::string suffix = std::to_string(getpid()) + "_" + std::to_string(canary_seq);
    const size_t pad_lines = static_cast<size_t>((static_cast<unsigned long long>(getpid()) + canary_seq) % 5ULL) + 1U;

    std::string bad_src(pad_lines, '\n');
    bad_src += "int lastelle_tidy_canary_bad() {\n"
               "    const int* p = 0;\n"
               "    if (p != 0) return *p;\n"
               "    try {\n"
               "        return 1;\n"
               "    } catch (...) {}\n"
               "    return 0;\n"
               "}\n";

    std::filesystem::path bad_path = canary_dir.path / ("lastelle_tidy_canary_bad_" + suffix + ".cpp");
    if (!write_file_exclusive_strict(bad_path, bad_src)) return false;
    ScopedTempFile bad_canary(bad_path);

    std::filesystem::path ok_path = canary_dir.path / ("lastelle_tidy_canary_ok_" + suffix + ".cpp");
    if (!write_file_exclusive_strict(ok_path, "int lastelle_tidy_canary_ok(int value) { return value + 1; }\n")) {
        return false;
    }
    ScopedTempFile ok_canary(ok_path);

    auto check_ok_canary = [&]() {
        ExecResult ok_res = run_exec_capture({bin_path, "--config={}", checks_arg, "--warnings-as-errors=*",
                                              "--use-color=false", ok_canary.path.string(), "--", "-std=c++20"},
                                             &canary_dir.path);
        if (ok_res.spawn_failed || ok_res.signaled || ok_res.exit_code != 0) return false;
        return ok_res.output.find("error:") == std::string::npos && ok_res.output.find("warning:") == std::string::npos;
    };

    pid_t ok_pid = fork();
    if (ok_pid == 0) {
        _exit(check_ok_canary() ? 0 : 1);
    }

    ExecResult bad_res = run_exec_capture({bin_path, "--config={}", checks_arg, "--warnings-as-errors=*",
                                           "--use-color=false", bad_canary.path.string(), "--", "-std=c++20"},
                                          &canary_dir.path);
    const std::string bad_path_str = bad_canary.path.string();
    bool bad_ok =
        !bad_res.spawn_failed && !bad_res.signaled && bad_res.exit_code != 0 &&
        output_has_canary_diagnostic(bad_res.output, {bad_path_str + ":" + std::to_string(pad_lines + 2) + ":",
                                                      "[modernize-use-nullptr,-warnings-as-errors]"}) &&
        output_has_canary_diagnostic(bad_res.output, {bad_path_str + ":" + std::to_string(pad_lines + 6) + ":",
                                                      "[bugprone-empty-catch,-warnings-as-errors]"});

    bool ok_passed = false;
    if (ok_pid > 0) {
        int status = 0;
        pid_t waited = -1;
        do {
            waited = waitpid(ok_pid, &status, 0);
        } while (waited < 0 && errno == EINTR);
        ok_passed = (waited == ok_pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    } else {
        ok_passed = check_ok_canary();
    }
    return bad_ok && ok_passed;
}

std::string first_diagnostic_line(const std::string& output) {
    std::istringstream iss(output);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.find("error:") != std::string::npos || line.find("warning:") != std::string::npos) {
            return line;
        }
    }
    iss.clear();
    iss.str(output);
    while (std::getline(iss, line)) {
        if (!line.empty()) return line;
    }
    return {};
}

void collect_sources_strict(const std::filesystem::path& repo_root, CollectedSources& out,
                            const std::filesystem::path& cur_dir, std::vector<Diagnostic>& diags) {
    std::error_code ec;
    std::filesystem::directory_iterator it(cur_dir, ec);
    if (ec) {
        std::string rel = cur_dir.lexically_relative(repo_root).generic_string();
        diags.push_back({"GOV-014", rel, 0, 0,
                         "Unable to traverse directory during static analysis (failing closed): " + ec.message(),
                         "Restore read permissions."});
        return;
    }
    std::filesystem::directory_iterator end;
    while (it != end) {
        std::filesystem::path entry_path = it->path();
        std::string rel = entry_path.lexically_relative(repo_root).generic_string();
        std::string fname = entry_path.filename().string();

        ec.clear();
        bool is_link = it->is_symlink(ec);
        if (ec) {
            diags.push_back({"GOV-014", rel, 0, 0,
                             "Unable to inspect entry during static analysis (failing closed): " + ec.message(),
                             "Restore read permissions."});
        } else if (is_link) {
            diags.push_back({"ARCH-002", rel, 0, 0, "Symlink prohibited inside governed source/test tree.",
                             "Replace symlink with a regular file."});
        } else {
            ec.clear();
            bool is_dir = it->is_directory(ec);
            if (ec) {
                diags.push_back({"GOV-014", rel, 0, 0,
                                 "Unable to inspect directory during static analysis (failing closed): " + ec.message(),
                                 "Restore read permissions."});
            } else if (is_dir) {
                collect_sources_strict(repo_root, out, entry_path, diags);
            } else {
                ec.clear();
                bool is_reg = it->is_regular_file(ec);
                if (ec) {
                    diags.push_back({"GOV-014", rel, 0, 0,
                                     "Unable to inspect file during static analysis (failing closed): " + ec.message(),
                                     "Restore read permissions."});
                } else if (is_reg) {
                    if (fname == ".clang-tidy") {
                        diags.push_back(
                            {"GOV-012", rel, 0, 0, "Unauthorized local .clang-tidy override file prohibited: " + rel,
                             "Remove local override; static analysis is enforced by the canonical check profile."});
                    } else if (is_translation_unit(entry_path) || is_header_file(entry_path)) {
                        bool stat_failed = false;
                        if (has_multiple_hardlinks(entry_path, stat_failed)) {
                            diags.push_back({"ARCH-002", rel, 0, 0,
                                             "Hardlinked file prohibited inside governed source/test tree.",
                                             "Replace hardlink with an independent file."});
                        } else if (stat_failed) {
                            diags.push_back({"GOV-014", rel, 0, 0,
                                             "Unable to stat file during static analysis (failing closed).",
                                             "Restore file permissions."});
                        }
                        std::ifstream ifs(entry_path, std::ios::binary);
                        if (!ifs) {
                            diags.push_back({"GOV-014", rel, 0, 0,
                                             "Unreadable C/C++ file during static analysis (failing closed).",
                                             "Restore read permissions."});
                        } else {
                            if (is_translation_unit(entry_path)) {
                                out.tus.insert(entry_path);
                            } else {
                                out.headers.insert(entry_path);
                            }
                        }
                    }
                }
            }
        }

        ec.clear();
        it.increment(ec);
        if (ec) {
            diags.push_back({"GOV-014", rel, 0, 0,
                             "Directory traversal failed during static analysis (failing closed): " + ec.message(),
                             "Restore read permissions."});
            break;
        }
    }
}

std::vector<std::filesystem::path> discover_feature_dirs(const std::filesystem::path& repo_root,
                                                         std::vector<Diagnostic>& diags) {
    std::vector<std::filesystem::path> feature_dirs;
    std::filesystem::path feats_root = repo_root / "src/features";
    std::error_code ec;
    std::filesystem::file_status feats_st = std::filesystem::symlink_status(feats_root, ec);
    if (feats_st.type() == std::filesystem::file_type::symlink) {
        diags.push_back({"ARCH-002", "src/features", 0, 0, "src/features directory cannot be a symlink.",
                         "Replace src/features symlink with a regular directory."});
        return feature_dirs;
    }
    if (feats_st.type() == std::filesystem::file_type::not_found) return feature_dirs;
    if (ec) {
        diags.push_back({"GOV-014", "src/features", 0, 0,
                         "Unable to inspect src/features (failing closed): " + ec.message(),
                         "Restore read permissions."});
        return feature_dirs;
    }
    if (feats_st.type() != std::filesystem::file_type::directory) return feature_dirs;
    std::filesystem::directory_iterator it(feats_root, ec);
    if (ec) {
        diags.push_back({"GOV-014", "src/features", 0, 0,
                         "Unable to traverse src/features (failing closed): " + ec.message(),
                         "Restore read permissions."});
        return feature_dirs;
    }
    std::filesystem::directory_iterator end;
    while (it != end) {
        ec.clear();
        bool is_link = it->is_symlink(ec);
        if (!ec && !is_link) {
            ec.clear();
            if (it->is_directory(ec) && !ec) {
                feature_dirs.push_back(it->path());
            }
        }
        ec.clear();
        it.increment(ec);
        if (ec) {
            diags.push_back({"GOV-014", "src/features", 0, 0,
                             "Failed iterating src/features (failing closed): " + ec.message(),
                             "Restore read permissions."});
            break;
        }
    }
    std::sort(feature_dirs.begin(), feature_dirs.end());
    return feature_dirs;
}

bool classify_dune_zone_and_flags(const std::filesystem::path& repo_root,
                                  const std::vector<std::filesystem::path>& feature_dirs,
                                  const std::filesystem::path& file_path, std::string& out_zone,
                                  std::vector<std::string>& out_flags, std::vector<Diagnostic>& diags) {
    std::string rel = file_path.lexically_relative(repo_root).generic_string();
    std::string fw_inc = "-I" + (repo_root / "src/framework").string();

    if (rel.rfind("src/framework/", 0) == 0) {
        out_zone = "framework";
        out_flags.push_back(fw_inc);
        return true;
    }
    if (rel.rfind("src/features/", 0) == 0) {
        std::string rest = rel.substr(std::string("src/features/").size());
        size_t slash = rest.find('/');
        if (slash == std::string::npos || slash == 0) {
            diags.push_back({"ARCH-001", rel, 0, 0, "Feature file must reside inside src/features/<name>/.",
                             "Move file into an isolated feature subdirectory."});
            return false;
        }
        std::string feat_name = rest.substr(0, slash);
        out_zone = "feature:" + feat_name;
        out_flags.push_back(fw_inc);
        out_flags.push_back("-I" + (repo_root / "src/features" / feat_name).string());
        return true;
    }
    if (rel.rfind("src/app/", 0) == 0) {
        out_zone = "app";
        out_flags.push_back(fw_inc);
        for (const auto& fdir : feature_dirs) {
            out_flags.push_back("-I" + fdir.string());
        }
        return true;
    }
    if (rel.rfind("tests/", 0) == 0) {
        out_zone = "tests";
        out_flags.push_back(fw_inc);
        for (const auto& fdir : feature_dirs) {
            out_flags.push_back("-I" + fdir.string());
        }
        return true;
    }

    diags.push_back({"ARCH-001", rel, 0, 0, "File outside Dune zones cannot be analyzed cleanly.",
                     "Move file into src/framework/, src/features/<name>/, or src/app/."});
    return false;
}

struct AnalyzerContext {
    std::string clang_bin;
    std::string tidy_bin;
    std::string sdk_path;
    std::string header_filter;
    std::string checks_arg;
    std::filesystem::path tmp_dir;
};

struct AnalysisTarget {
    std::filesystem::path tu_path;
    std::string report_label;
    std::vector<std::string> inc_flags;
    size_t seq = 0;
    uintmax_t weight_bytes = 0;
    bool is_header_wrapper = false;
};

enum class AnalysisEngine : uint8_t { ClangAnalyze, ClangTidy };

struct EngineJob {
    size_t job_id = 0;
    size_t target_idx = 0;
    uintmax_t weight = 0;
    AnalysisEngine engine = AnalysisEngine::ClangAnalyze;
};

void run_clang_analyze_on_target(const AnalyzerContext& ctx, const AnalysisTarget& target,
                                 std::vector<Diagnostic>& diags) {
    std::filesystem::path tmp_plist_path =
        ctx.tmp_dir / ("lastelle_analyze_" + std::to_string(getpid()) + "_" + std::to_string(target.seq) + ".plist");

    std::vector<std::string> analyze_argv = {ctx.clang_bin,
                                             "-std=c++20",
                                             "--analyze",
                                             "-isysroot",
                                             ctx.sdk_path,
                                             "-Xanalyzer",
                                             kClangAnalyzerExtraPackages,
                                             "-Xanalyzer",
                                             "-analyzer-output=text",
                                             "-Xanalyzer",
                                             "-analyzer-werror"};
    if (target.is_header_wrapper) {
        analyze_argv.emplace_back("-Xanalyzer");
        analyze_argv.emplace_back("-analyzer-opt-analyze-headers");
    }
    analyze_argv.emplace_back("-Wall");
    analyze_argv.emplace_back("-Wextra");
    analyze_argv.emplace_back("-Werror");
    analyze_argv.emplace_back("-pedantic");
    analyze_argv.insert(analyze_argv.end(), target.inc_flags.begin(), target.inc_flags.end());
    analyze_argv.push_back("-o");
    analyze_argv.push_back(tmp_plist_path.string());
    analyze_argv.push_back(target.tu_path.string());

    ExecResult analyze_res = run_exec_capture(analyze_argv, &ctx.tmp_dir);
    ScopedTempFile tmp_plist;
    std::error_code plist_ec;
    if (std::filesystem::exists(tmp_plist_path, plist_ec) && !plist_ec) {
        tmp_plist = ScopedTempFile(tmp_plist_path);
    }
    if (analyze_res.spawn_failed || analyze_res.signaled) {
        diags.push_back({"GOV-014", target.report_label, 0, 0,
                         "clang++ --analyze execution failed abnormally (failing closed).",
                         "Verify clang++ installation and permissions."});
    } else if (analyze_res.exit_code != 0 || analyze_res.output.find("error:") != std::string::npos ||
               analyze_res.output.find("warning:") != std::string::npos) {
        std::string summary = first_diagnostic_line(analyze_res.output);
        if (summary.empty()) summary = "clang++ --analyze exited non-zero";
        diags.push_back({"GOV-014", target.report_label, 0, 0, "clang++ --analyze finding: " + summary,
                         "Fix the static analyzer defect cleanly without diagnostic suppressions."});
    }
}

void run_clang_tidy_on_target(const AnalyzerContext& ctx, const AnalysisTarget& target,
                              std::vector<Diagnostic>& diags) {
    std::vector<std::string> tidy_argv = {ctx.tidy_bin,
                                          "--config={}",
                                          ctx.checks_arg,
                                          "--warnings-as-errors=*",
                                          "--header-filter=" + ctx.header_filter,
                                          "--use-color=false",
                                          target.tu_path.string(),
                                          "--",
                                          "-std=c++20",
                                          "-isysroot",
                                          ctx.sdk_path};
    tidy_argv.insert(tidy_argv.end(), target.inc_flags.begin(), target.inc_flags.end());

    ExecResult tidy_res = run_exec_capture(tidy_argv, &ctx.tmp_dir);
    if (tidy_res.spawn_failed || tidy_res.signaled) {
        diags.push_back({"GOV-014", target.report_label, 0, 0,
                         "clang-tidy execution failed abnormally (failing closed).",
                         "Verify clang-tidy installation and permissions."});
    } else if (tidy_res.exit_code != 0) {
        std::string summary = first_diagnostic_line(tidy_res.output);
        if (summary.empty()) summary = "clang-tidy exited non-zero";
        diags.push_back({"GOV-014", target.report_label, 0, 0, "clang-tidy finding: " + summary,
                         "Fix the clang-tidy finding cleanly without diagnostic suppressions."});
    }
}

void run_engine_job(const AnalyzerContext& ctx, const AnalysisTarget& target, AnalysisEngine engine,
                    std::vector<Diagnostic>& diags) {
    if (engine == AnalysisEngine::ClangAnalyze) {
        run_clang_analyze_on_target(ctx, target, diags);
    } else {
        run_clang_tidy_on_target(ctx, target, diags);
    }
}

}

std::string canonical_clang_tidy_checks() {
    return "-*,bugprone-*,performance-*,"
           "misc-unused-parameters,misc-unused-using-decls,"
           "misc-redundant-expression,misc-definitions-in-headers,"
           "misc-throw-by-value-catch-by-reference,"
           "modernize-use-nullptr,modernize-use-override,"
           "modernize-redundant-void-arg,modernize-deprecated-headers";
}

std::vector<Diagnostic> analyze_repo_static(const std::string& repo_root, const StaticAnalysisOptions& opts) {
    std::vector<Diagnostic> diags;
    std::error_code ec;
    std::filesystem::path raw_root(repo_root);
    if (!std::filesystem::exists(raw_root, ec) || ec || !std::filesystem::is_directory(raw_root, ec) || ec) {
        diags.push_back({"GOV-014", repo_root, 0, 0, "Invalid repository root for static analysis (failing closed).",
                         "Pass a valid repository directory path."});
        return diags;
    }

    std::filesystem::path root = std::filesystem::canonical(raw_root, ec);
    if (ec) {
        diags.push_back({"GOV-014", repo_root, 0, 0,
                         "Unable to canonicalize repository root (failing closed): " + ec.message(),
                         "Verify directory permissions."});
        return diags;
    }

    std::filesystem::path tmp_dir;
    if (!resolve_canonical_temp_dir(tmp_dir)) {
        diags.push_back({"GOV-014", "tmp", 0, 0,
                         "Unable to resolve canonical temporary directory for static analysis (failing closed).",
                         "Verify TMPDIR points to an existing readable directory."});
        return diags;
    }

    ScopedTempDir run_tmp_dir;
    if (!create_private_temp_dir(tmp_dir, "lastelle_sa_run", run_tmp_dir)) {
        diags.push_back({"GOV-014", "tmp", 0, 0,
                         "Unable to create private temporary directory for static analysis (failing closed).",
                         "Verify temporary directory permissions and free space."});
        return diags;
    }

    std::string clang_bin = resolve_tool_binary(
        {opts.clang_bin,
         {"/usr/local/opt/llvm/bin/clang++", "/opt/homebrew/opt/llvm/bin/clang++", "/usr/bin/clang++"},
         "clang++"});
    if (clang_bin.empty() || !verify_clang_analyzer_identity(clang_bin, run_tmp_dir.path)) {
        diags.push_back({"GOV-014", "clang++", 0, 0,
                         "Valid clang++ binary not found or failed --version verification or analyzer canary check "
                         "(failing closed).",
                         "Ensure LLVM clang++ is installed and executable."});
        return diags;
    }

    std::string tidy_bin =
        resolve_tool_binary({opts.clang_tidy_bin,
                             {"/usr/local/opt/llvm/bin/clang-tidy", "/opt/homebrew/opt/llvm/bin/clang-tidy"},
                             "clang-tidy"});
    if (tidy_bin.empty() || !verify_clang_tidy_identity(tidy_bin, run_tmp_dir.path)) {
        diags.push_back({"GOV-014", "clang-tidy", 0, 0,
                         "Valid clang-tidy binary not found or failed identity verification (failing closed).",
                         "Install LLVM clang-tidy at /usr/local/opt/llvm/bin/clang-tidy or on PATH."});
        return diags;
    }

    std::string sdk_path = resolve_sdk_path(opts.sdk_path, run_tmp_dir.path);
    if (sdk_path.empty()) {
        diags.push_back({"GOV-014", "sdk", 0, 0, "Unable to resolve macOS SDK path via xcrun (failing closed).",
                         "Install Xcode Command Line Tools so xcrun --show-sdk-path succeeds."});
        return diags;
    }

    ec.clear();
    if (std::filesystem::exists(root / ".clang-tidy", ec) && !ec) {
        diags.push_back({"GOV-012", ".clang-tidy", 0, 0,
                         "Unauthorized local .clang-tidy override file prohibited: .clang-tidy",
                         "Remove local override; static analysis is enforced by the canonical check profile."});
    }

    std::filesystem::path src_dir = root / "src";
    ec.clear();
    std::filesystem::file_status src_st = std::filesystem::symlink_status(src_dir, ec);
    if (src_st.type() == std::filesystem::file_type::symlink) {
        diags.push_back({"ARCH-002", "src", 0, 0, "Top-level src/ directory cannot be a symlink.",
                         "Replace src symlink with a regular directory."});
        return diags;
    }
    if (ec || src_st.type() != std::filesystem::file_type::directory) {
        diags.push_back({"GOV-014", "src", 0, 0, "Missing src/ directory for static analysis (failing closed).",
                         "Ensure repository follows Dune layout with src/."});
        return diags;
    }

    std::vector<std::filesystem::path> feature_dirs = discover_feature_dirs(root, diags);

    CollectedSources collected;
    collect_sources_strict(root, collected, src_dir, diags);

    if (opts.include_tests) {
        std::filesystem::path tests_dir = root / "tests";
        ec.clear();
        std::filesystem::file_status tests_st = std::filesystem::symlink_status(tests_dir, ec);
        if (tests_st.type() == std::filesystem::file_type::symlink) {
            diags.push_back({"ARCH-002", "tests", 0, 0, "Top-level tests/ directory cannot be a symlink.",
                             "Replace tests symlink with a regular directory."});
        } else if (tests_st.type() == std::filesystem::file_type::not_found) {
            ec.clear();
        } else if (ec) {
            diags.push_back({"GOV-014", "tests", 0, 0,
                             "Unable to inspect tests/ directory (failing closed): " + ec.message(),
                             "Restore read permissions."});
        } else if (tests_st.type() == std::filesystem::file_type::directory) {
            collect_sources_strict(root, collected, tests_dir, diags);
        }
    }

    if (collected.tus.empty() && collected.headers.empty()) {
        diags.push_back({"GOV-014", "src", 0, 0,
                         "No C/C++ translation units or headers discovered for static analysis (failing closed).",
                         "Ensure C/C++ sources exist under src/."});
        return diags;
    }

    AnalyzerContext ctx{clang_bin,
                        tidy_bin,
                        sdk_path,
                        "^" + regex_escape(root.string()) + "/(src|tests)/.*",
                        "--checks=" + canonical_clang_tidy_checks(),
                        run_tmp_dir.path};

    std::vector<AnalysisTarget> targets;
    std::vector<ScopedTempFile> owned_wrappers;
    const std::string pid_str = std::to_string(getpid());

    size_t seq = 0;
    for (const auto& tu : collected.tus) {
        ++seq;
        std::string zone;
        std::vector<std::string> inc_flags;
        if (!classify_dune_zone_and_flags(root, feature_dirs, tu, zone, inc_flags, diags)) {
            continue;
        }
        std::error_code tu_sz_ec;
        uintmax_t tu_sz = std::filesystem::file_size(tu, tu_sz_ec);
        if (tu_sz_ec) tu_sz = 1024;
        targets.push_back({tu, tu.lexically_relative(root).generic_string(), std::move(inc_flags), seq, tu_sz, false});
    }

    struct ZoneHeaders {
        std::vector<std::string> inc_flags;
        std::vector<std::filesystem::path> regular_headers;
        std::vector<std::filesystem::path> inline_headers;
        uintmax_t total_bytes = 0;
    };
    std::map<std::string, ZoneHeaders> headers_by_zone;
    for (const auto& hdr : collected.headers) {
        std::string zone;
        std::vector<std::string> inc_flags;
        if (!classify_dune_zone_and_flags(root, feature_dirs, hdr, zone, inc_flags, diags)) {
            continue;
        }
        auto& entry = headers_by_zone[zone];
        if (entry.inc_flags.empty()) entry.inc_flags = std::move(inc_flags);
        std::error_code hdr_sz_ec;
        uintmax_t hdr_sz = std::filesystem::file_size(hdr, hdr_sz_ec);
        if (hdr_sz_ec) hdr_sz = 1024;
        entry.total_bytes += hdr_sz;
        if (is_inline_impl_header(hdr)) {
            entry.inline_headers.push_back(hdr);
        } else {
            entry.regular_headers.push_back(hdr);
        }
    }

    for (const auto& [zone, zh] : headers_by_zone) {
        ++seq;
        std::string wname = "lastelle_hdr_check_";
        wname += pid_str;
        wname += "_";
        wname += std::to_string(seq);
        wname += ".cpp";
        std::filesystem::path wrapper_path = run_tmp_dir.path / wname;
        std::ostringstream wrapper_ss;
        for (const auto& hdr : zh.regular_headers) {
            wrapper_ss << "#include \"" << hdr.string() << "\"\n";
        }
        for (const auto& hdr : zh.inline_headers) {
            wrapper_ss << "#include \"" << hdr.string() << "\"\n";
        }
        wrapper_ss << "int lastelle_header_coverage_anchor_" << seq << "() { return 0; }\n";
        if (!write_file_exclusive_strict(wrapper_path, wrapper_ss.str())) {
            diags.push_back({"GOV-014", zone, 0, 0,
                             "Unable to write temporary header analysis wrapper (failing closed).",
                             "Verify temporary directory permissions and free space."});
            continue;
        }
        ScopedTempFile wrapper_tu(wrapper_path);
        std::string label = "headers(";
        label += zone;
        label += ")";
        uintmax_t hdr_w = std::max<uintmax_t>(16384, zh.total_bytes * 3);
        targets.push_back({wrapper_tu.path, label, zh.inc_flags, seq, hdr_w, true});
        owned_wrappers.push_back(std::move(wrapper_tu));
    }

    std::vector<EngineJob> jobs;
    jobs.reserve(targets.size() * 2);
    for (size_t i = 0; i < targets.size(); ++i) {
        uintmax_t base_w = std::max<uintmax_t>(1, targets[i].weight_bytes);
        jobs.push_back({jobs.size(), i, base_w * 4, AnalysisEngine::ClangAnalyze});
        jobs.push_back({jobs.size(), i, base_w, AnalysisEngine::ClangTidy});
    }

    std::vector<size_t> exec_order(jobs.size());
    for (size_t i = 0; i < jobs.size(); ++i)
        exec_order[i] = i;
    std::sort(exec_order.begin(), exec_order.end(), [&](size_t a, size_t b) {
        if (jobs[a].weight != jobs[b].weight) return jobs[a].weight > jobs[b].weight;
        return jobs[a].job_id < jobs[b].job_id;
    });

    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    size_t max_jobs = (ncpu > 0) ? static_cast<size_t>(ncpu) : 1;
    if (max_jobs > 8) max_jobs = 8;
    if (jobs.size() < max_jobs) max_jobs = jobs.size();

    if (max_jobs <= 1) {
        for (const auto& job : jobs) {
            run_engine_job(ctx, targets[job.target_idx], job.engine, diags);
        }
        return diags;
    }

    std::vector<std::filesystem::path> result_paths;
    result_paths.reserve(jobs.size());
    for (size_t i = 0; i < jobs.size(); ++i) {
        std::string rname = "lastelle_sa_res_";
        rname += pid_str;
        rname += "_";
        rname += std::to_string(i);
        rname += ".json";
        result_paths.push_back(run_tmp_dir.path / rname);
    }

    std::vector<bool> worker_ok(jobs.size(), false);
    std::map<pid_t, size_t> active;

    auto reap_one = [&]() {
        int status = 0;
        pid_t done = -1;
        do {
            done = waitpid(-1, &status, 0);
        } while (done < 0 && errno == EINTR);
        if (done > 0) {
            auto it = active.find(done);
            if (it != active.end()) {
                worker_ok[it->second] = WIFEXITED(status) && (WEXITSTATUS(status) == 0);
                active.erase(it);
            }
        } else if (done < 0 && errno == ECHILD) {
            active.clear();
        }
    };

    for (size_t idx : exec_order) {
        while (active.size() >= max_jobs) {
            reap_one();
        }
        const EngineJob& job = jobs[idx];
        pid_t pid = fork();
        if (pid < 0) {
            diags.push_back({"GOV-014", targets[job.target_idx].report_label, 0, 0,
                             "Unable to spawn static analysis worker process (failing closed).",
                             "Verify system process limits."});
            continue;
        }
        if (pid == 0) {
            std::vector<Diagnostic> local_diags;
            run_engine_job(ctx, targets[job.target_idx], job.engine, local_diags);
            JsonArray arr;
            arr.reserve(local_diags.size());
            for (const auto& d : local_diags) {
                arr.push_back(d.to_json());
            }
            bool wrote = write_file_exclusive_strict(result_paths[idx], JsonValue(std::move(arr)).dump());
            _exit(wrote ? 0 : 1);
        }
        active[pid] = idx;
    }

    while (!active.empty()) {
        reap_one();
    }

    for (size_t i = 0; i < jobs.size(); ++i) {
        const std::string& label = targets[jobs[i].target_idx].report_label;
        ScopedTempFile result_guard;
        std::error_code res_ec;
        if (std::filesystem::exists(result_paths[i], res_ec) && !res_ec) {
            result_guard = ScopedTempFile(result_paths[i]);
        }
        if (!worker_ok[i]) {
            diags.push_back({"GOV-014", label, 0, 0, "Static analysis worker exited abnormally (failing closed).",
                             "Re-run static analysis and verify toolchain health."});
            continue;
        }
        std::ifstream ifs(result_paths[i], std::ios::binary);
        if (!ifs) {
            diags.push_back({"GOV-014", label, 0, 0, "Missing static analysis worker result (failing closed).",
                             "Verify temporary directory permissions."});
            continue;
        }
        std::ostringstream ss;
        ss << ifs.rdbuf();
        if (ifs.bad()) {
            diags.push_back({"GOV-014", label, 0, 0, "Failed reading static analysis worker result (failing closed).",
                             "Verify temporary directory health."});
            continue;
        }
        try {
            JsonValue parsed = JsonValue::parse(ss.str());
            if (!parsed.is_array()) {
                diags.push_back({"GOV-014", label, 0, 0, "Malformed static analysis worker output (failing closed).",
                                 "Inspect static_analysis_gate worker output."});
                continue;
            }
            for (const auto& item : parsed.as_array()) {
                diags.push_back({item.get_string("control_id"), item.get_string("path"),
                                 static_cast<int>(item.get_int("line", 0)), static_cast<int>(item.get_int("column", 0)),
                                 item.get_string("message"), item.get_string("remediation")});
            }
        } catch (const std::exception&) {
            diags.push_back({"GOV-014", label, 0, 0, "Failed parsing static analysis worker JSON (failing closed).",
                             "Inspect static_analysis_gate worker output."});
        }
    }

    return diags;
}

}
