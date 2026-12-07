#include "policy.hpp"
#include "json.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <filesystem>
#include <limits>
#include <stdexcept>

namespace lastelle {

namespace {

constexpr size_t kMaxPolicyFileBytes = size_t{1} * 1024 * 1024;

bool is_macos_system_dir_alias(const std::filesystem::path& p) {
    std::string s = p.string();
    if (s != "/var" && s != "/tmp" && s != "/etc") return false;
    std::error_code ec;
    std::filesystem::path target = std::filesystem::read_symlink(p, ec);
    if (ec) return false;
    std::string t = target.string();
    return t == ("private" + s) || t == ("/private" + s);
}

void reject_symlinked_parent_dirs(const std::string& raw_path) {
    std::error_code ec;
    std::filesystem::path p(raw_path);
    std::filesystem::path abs_p = p.is_absolute() ? p : (std::filesystem::current_path(ec) / p);
    if (ec) throw std::runtime_error("unable to resolve working directory for policy path: " + raw_path);
    std::filesystem::path parent = abs_p.parent_path();
    std::filesystem::path cur;
    for (const auto& comp : parent) {
        cur /= comp;
        if (comp == "/" || comp == "." || comp.empty()) continue;
        struct stat pst{};
        if (lstat(cur.c_str(), &pst) != 0) {
            throw std::runtime_error("unable to inspect policy parent directory: " + cur.string());
        }
        if (S_ISLNK(pst.st_mode) && !is_macos_system_dir_alias(cur)) {
            throw std::runtime_error("symlinked parent directory prohibited for policy file: " + cur.string());
        }
    }
}

std::string read_policy_file_strict(const std::string& path) {
    if (path.empty() || path.find('\0') != std::string::npos) {
        throw std::runtime_error("invalid policy file path");
    }
    reject_symlinked_parent_dirs(path);
    int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        throw std::runtime_error("unable to open policy file: " + path);
    }
    struct stat st{};
    if (fstat(fd, &st) != 0) {
        close(fd);
        throw std::runtime_error("unable to stat policy file: " + path);
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        throw std::runtime_error("policy file must be a regular file (non-regular/device/directory prohibited): " +
                                 path);
    }
    if (st.st_nlink != 1) {
        close(fd);
        throw std::runtime_error("hardlinked or unlinked policy file prohibited: " + path);
    }
    std::string out;
    char buf[4096];
    while (true) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            throw std::runtime_error("failed reading policy file: " + path);
        }
        if (n == 0) break;
        if (out.size() + static_cast<size_t>(n) > kMaxPolicyFileBytes) {
            close(fd);
            throw std::runtime_error("policy file exceeds 1 MiB limit: " + path);
        }
        out.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return out;
}

}

Policy Policy::defaults() {
    Policy p;
    p.allowed_markdown_basenames = {"AGENTS.md", "FEATURE_MAP.md"};
    p.protected_path_prefixes = {".agents/", ".git/hooks/", "policy/", "governance/"};
    p.protected_exact_files = {"AGENTS.md", "Makefile"};
    p.forbidden_command_patterns = {"rm -rf", "rm -fr", "git reset --hard", "git clean -fd", "chmod -R",
                                    "chown ", "mkfs",   "dd if=",           "--no-verify"};
    p.forbidden_timer_tokens = {"std::this_thread::sleep_for",
                                "std::this_thread::sleep_until",
                                "usleep(",
                                "nanosleep(",
                                "sleep(",
                                "setTimeout(",
                                "setInterval(",
                                "http-equiv=\"refresh\"",
                                "http-equiv='refresh'"};
    p.forbidden_antipattern_tokens = {std::string("TO") + "DO",        std::string("FIX") + "ME",
                                      std::string("HA") + "CK",        std::string("WORK") + "AROUND",
                                      std::string("NO") + "LINT",      std::string("NO") + "LINTNEXTLINE",
                                      std::string("NO") + "LINTBEGIN", std::string("diagnostic ") + "ignored",
                                      std::string("sys") + "tem("};
    p.approved_external_headers = {"sqlite3.h"};
    p.max_includes_per_file = 16;
    p.max_virtual_declarations_per_file = 2;
    p.max_inheritance_per_file = 2;
    p.forbidden_abstraction_patterns = {std::string("Abstract") + "Factory", std::string("Factory") + "Factory",
                                        std::string("Manager") + "Impl",     std::string("Service") + "Proxy",
                                        std::string("Base") + "Wrapper",     std::string("Generic") + "Handler"};
    return p;
}

Policy Policy::load_file(const std::string& path) {
    std::string raw = read_policy_file_strict(path);
    JsonValue root = JsonValue::parse(raw);
    if (!root.is_object()) throw std::runtime_error("policy file root must be a JSON object");

    Policy p = Policy::defaults();
    auto load_if_present = [&](const char* key, std::vector<std::string>& dest) {
        if (const JsonValue* v = root.get(key)) {
            if (!v->is_array()) {
                throw std::runtime_error(std::string("policy field must be a string array: ") + key);
            }
            std::vector<std::string> items;
            items.reserve(v->as_array().size());
            for (const auto& elem : v->as_array()) {
                if (!elem.is_string()) {
                    throw std::runtime_error(std::string("policy array element must be a string: ") + key);
                }
                items.push_back(elem.as_string());
            }
            dest = std::move(items);
        }
    };
    load_if_present("allowed_markdown_basenames", p.allowed_markdown_basenames);
    load_if_present("allowed_markdown_prefixes", p.allowed_markdown_prefixes);
    load_if_present("protected_path_prefixes", p.protected_path_prefixes);
    load_if_present("protected_exact_files", p.protected_exact_files);
    load_if_present("forbidden_command_patterns", p.forbidden_command_patterns);
    load_if_present("forbidden_timer_tokens", p.forbidden_timer_tokens);
    load_if_present("forbidden_antipattern_tokens", p.forbidden_antipattern_tokens);
    load_if_present("approved_external_headers", p.approved_external_headers);
    load_if_present("forbidden_abstraction_patterns", p.forbidden_abstraction_patterns);

    constexpr int64_t kMaxIntCeiling = static_cast<int64_t>(std::numeric_limits<int>::max());
    if (const JsonValue* v = root.get("max_includes_per_file")) {
        if (!v->is_int() || v->as_int() <= 0 || v->as_int() > kMaxIntCeiling) {
            throw std::runtime_error("policy max_includes_per_file must be a positive 32-bit integer");
        }
        p.max_includes_per_file = static_cast<int>(v->as_int());
    }
    if (const JsonValue* v = root.get("max_virtual_declarations_per_file")) {
        if (!v->is_int() || v->as_int() < 0 || v->as_int() > kMaxIntCeiling) {
            throw std::runtime_error("policy max_virtual_declarations_per_file must be a non-negative 32-bit integer");
        }
        p.max_virtual_declarations_per_file = static_cast<int>(v->as_int());
    }
    if (const JsonValue* v = root.get("max_inheritance_per_file")) {
        if (!v->is_int() || v->as_int() < 0 || v->as_int() > kMaxIntCeiling) {
            throw std::runtime_error("policy max_inheritance_per_file must be a non-negative 32-bit integer");
        }
        p.max_inheritance_per_file = static_cast<int>(v->as_int());
    }
    return p;
}

}
