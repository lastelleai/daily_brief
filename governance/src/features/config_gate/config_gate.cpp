#include "config_gate.hpp"

#include "json.hpp"
#include "policy.hpp"

#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cctype>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <optional>
#include <set>
#include <sstream>

namespace lastelle {

namespace {

struct ConfigReadSpec {
    std::filesystem::path repo_root;
    std::string rel_path;
    bool require_exec = false;
};

bool is_stale_path(const std::string& s) {
    return s.find("/Users/basilisk/governance") != std::string::npos ||
           s.find("/.gemini/antigravity/scratch/agent-board") != std::string::npos;
}

bool is_executable_regular_file(const std::filesystem::path& p) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(p, ec) || ec) return false;
    return access(p.c_str(), X_OK) == 0;
}

bool verify_gate_binary_identity(const std::string& bin_path) {
    int pipefd[2];
    if (pipe(pipefd) != 0) return false;
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return false;
    }
    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0 || dup2(pipefd[1], STDERR_FILENO) < 0) _exit(126);
        close(pipefd[1]);
        std::string arg0 = bin_path;
        std::string arg1 = "--help";
        char* cargs[] = {arg0.data(), arg1.data(), nullptr};
        execv(bin_path.c_str(), cargs);
        _exit(127);
    }
    close(pipefd[1]);
    std::string out;
    char buf[4096];
    while (true) {
        ssize_t n = read(pipefd[0], buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    close(pipefd[0]);
    int status = 0;
    pid_t waited = -1;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) return false;
    return out.find("lastelle-gate") != std::string::npos && out.find("--hook") != std::string::npos &&
           out.find("--scan") != std::string::npos;
}

std::string trim_copy(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start])))
        ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1])))
        --end;
    return s.substr(start, end - start);
}

std::vector<std::string> split_ws(const std::string& s) {
    std::vector<std::string> tokens;
    std::istringstream iss(s);
    std::string tok;
    while (iss >> tok)
        tokens.push_back(tok);
    return tokens;
}

std::optional<std::string> read_config_strict(const ConfigReadSpec& spec, std::vector<Diagnostic>& diags) {
    std::filesystem::path full = spec.repo_root / spec.rel_path;
    std::error_code ec;
    std::filesystem::file_status st = std::filesystem::symlink_status(full, ec);
    if (st.type() == std::filesystem::file_type::symlink) {
        diags.push_back({"ARCH-002", spec.rel_path, 0, 0, "Config file cannot be a symlink.",
                         "Replace symlink with a regular config file."});
        return std::nullopt;
    }
    if (ec || st.type() != std::filesystem::file_type::regular) {
        diags.push_back({"GOV-014", spec.rel_path, 0, 0,
                         "Required or present config file is missing or not a regular file (failing closed).",
                         "Restore a valid regular config file."});
        return std::nullopt;
    }
    struct stat lst{};
    if (lstat(full.c_str(), &lst) != 0) {
        diags.push_back({"GOV-014", spec.rel_path, 0, 0, "Unable to stat config file (failing closed).",
                         "Restore file permissions."});
        return std::nullopt;
    }
    if (lst.st_nlink > 1) {
        diags.push_back({"ARCH-002", spec.rel_path, 0, 0, "Hardlinked config file prohibited.",
                         "Replace hardlink with an independent file."});
        return std::nullopt;
    }
    if (spec.require_exec && access(full.c_str(), X_OK) != 0) {
        diags.push_back({"GOV-014", spec.rel_path, 0, 0, "Executable config script lacks execute permission.",
                         "Set executable mode (chmod +x) on the hook script."});
        return std::nullopt;
    }
    std::ifstream ifs(full, std::ios::binary);
    if (!ifs) {
        diags.push_back(
            {"GOV-014", spec.rel_path, 0, 0, "Unreadable config file (failing closed).", "Restore read permissions."});
        return std::nullopt;
    }
    std::ostringstream ss;
    ss << ifs.rdbuf();
    if (ifs.bad()) {
        diags.push_back({"GOV-014", spec.rel_path, 0, 0, "Failed reading config file (failing closed).",
                         "Verify filesystem health."});
        return std::nullopt;
    }
    return ss.str();
}

std::string resolve_repo_path(const std::filesystem::path& repo_root, const std::string& raw_path) {
    std::filesystem::path p(raw_path);
    if (p.is_absolute()) return raw_path;
    return (repo_root / p).lexically_normal().string();
}

void validate_gate_invocation(const std::filesystem::path& repo_root, const std::string& rel_path,
                              const std::vector<std::string>& tokens, bool require_hook,
                              std::vector<Diagnostic>& diags) {
    if (tokens.empty()) {
        diags.push_back({"GOV-014", rel_path, 0, 0, "Empty governance command in config (failing closed).",
                         "Specify an executable lastelle-gate command."});
        return;
    }
    std::string resolved_bin = resolve_repo_path(repo_root, tokens[0]);
    if (is_stale_path(tokens[0]) || !is_executable_regular_file(resolved_bin) ||
        !verify_gate_binary_identity(resolved_bin)) {
        diags.push_back(
            {"GOV-014", rel_path, 0, 0,
             "Governance gate binary is missing, stale, not executable, or failed identity verification: " + tokens[0],
             "Point config to the live built lastelle-gate executable."});
    }
    bool saw_mode = false;
    bool saw_policy = false;
    for (size_t i = 1; i < tokens.size(); ++i) {
        if (is_stale_path(tokens[i])) {
            diags.push_back({"GOV-014", rel_path, 0, 0, "Stale governance path reference in config: " + tokens[i],
                             "Update config path to the live repository location."});
        }
        if (require_hook && tokens[i] == "--hook") saw_mode = true;
        if (!require_hook && tokens[i] == "--scan") saw_mode = true;
        if (tokens[i] == "--policy" && i + 1 < tokens.size()) {
            saw_policy = true;
            const std::string& pol_path = tokens[i + 1];
            if (is_stale_path(pol_path)) {
                diags.push_back({"GOV-014", rel_path, 0, 0, "Stale policy path reference in config: " + pol_path,
                                 "Update policy path to the live controls.json location."});
            } else {
                try {
                    (void)Policy::load_file(resolve_repo_path(repo_root, pol_path));
                } catch (const std::exception&) {
                    diags.push_back({"GOV-014", rel_path, 0, 0,
                                     "Policy file referenced by config is missing or invalid: " + pol_path,
                                     "Point --policy to a valid controls.json file."});
                }
            }
        }
    }
    if (!saw_mode) {
        diags.push_back({"GOV-014", rel_path, 0, 0,
                         require_hook ? "Hook command missing required --hook flag."
                                      : "Pre-commit script missing required --scan flag.",
                         "Include the required governance gate mode flag."});
    }
    if (!saw_policy) {
        diags.push_back({"GOV-014", rel_path, 0, 0, "Governance command missing required --policy <path> argument.",
                         "Pass --policy pointing to policy/controls.json."});
    }
}

void validate_hooks_json(const std::filesystem::path& repo_root, std::vector<Diagnostic>& diags) {
    const std::string rel = ".agents/hooks.json";
    auto content = read_config_strict({repo_root, rel, false}, diags);
    if (!content.has_value()) return;
    JsonValue doc;
    try {
        doc = JsonValue::parse(*content);
    } catch (const std::exception& ex) {
        diags.push_back(
            {"GOV-014", rel, 0, 0, std::string("Invalid JSON in hooks.json: ") + ex.what(), "Fix hooks.json syntax."});
        return;
    }
    if (!doc.is_object()) {
        diags.push_back({"GOV-014", rel, 0, 0, "hooks.json root must be a JSON object.", "Restore valid hooks.json."});
        return;
    }
    const JsonValue* gate = doc.get("lastelle-governance-gate");
    if (!gate || !gate->is_object()) {
        diags.push_back({"GOV-014", rel, 0, 0, "hooks.json missing lastelle-governance-gate object.",
                         "Register lastelle-governance-gate PreToolUse hook."});
        return;
    }
    const JsonValue* pre = gate->get("PreToolUse");
    if (!pre || !pre->is_array() || pre->as_array().empty()) {
        diags.push_back({"GOV-014", rel, 0, 0, "hooks.json missing non-empty PreToolUse array.",
                         "Configure PreToolUse hook entries."});
        return;
    }
    bool covered_tools = false;
    for (const auto& entry : pre->as_array()) {
        if (!entry.is_object()) {
            diags.push_back({"GOV-014", rel, 0, 0, "PreToolUse entry must be an object.", "Fix hooks.json schema."});
            continue;
        }
        std::string matcher = entry.get_string("matcher");
        std::set<std::string> matcher_tokens;
        std::istringstream mss(matcher);
        std::string mtok;
        while (std::getline(mss, mtok, '|')) {
            std::string trimmed = trim_copy(mtok);
            if (!trimmed.empty()) matcher_tokens.insert(std::move(trimmed));
        }
        if (matcher_tokens.count("write_file") > 0 && matcher_tokens.count("edit_file") > 0 &&
            matcher_tokens.count("run_command") > 0) {
            covered_tools = true;
        }
        const JsonValue* hooks = entry.get("hooks");
        if (!hooks || !hooks->is_array() || hooks->as_array().empty()) {
            diags.push_back({"GOV-014", rel, 0, 0, "PreToolUse entry missing non-empty hooks array.",
                             "Add command hook definition."});
            continue;
        }
        for (const auto& hook : hooks->as_array()) {
            if (!hook.is_object()) {
                diags.push_back({"GOV-014", rel, 0, 0, "Hook definition must be an object.", "Fix hooks.json schema."});
                continue;
            }
            if (hook.get_string("type") != "command") {
                diags.push_back({"GOV-014", rel, 0, 0, "Hook type must be 'command'.", "Set hook type to command."});
            }
            if (hook.get_int("timeout", 0) <= 0) {
                diags.push_back({"GOV-014", rel, 0, 0, "Hook timeout must be a positive integer.",
                                 "Set a positive timeout in hooks.json."});
            }
            std::string cmd = hook.get_string("command");
            validate_gate_invocation(repo_root, rel, split_ws(cmd), true, diags);
        }
    }
    if (!covered_tools) {
        diags.push_back({"GOV-014", rel, 0, 0, "hooks.json matcher must cover write_file, edit_file, and run_command.",
                         "Set matcher to write_file|edit_file|run_command."});
    }
}

void validate_antigravity_mcp_json(const std::filesystem::path& repo_root, std::vector<Diagnostic>& diags) {
    const std::string rel = "configs/antigravity_mcp.json";
    std::error_code ec;
    if (!std::filesystem::exists(repo_root / rel, ec) && !ec) return;
    auto content = read_config_strict({repo_root, rel, false}, diags);
    if (!content.has_value()) return;
    JsonValue doc;
    try {
        doc = JsonValue::parse(*content);
    } catch (const std::exception& ex) {
        diags.push_back({"GOV-014", rel, 0, 0, std::string("Invalid JSON in antigravity_mcp.json: ") + ex.what(),
                         "Fix antigravity_mcp.json syntax."});
        return;
    }
    const JsonValue* servers = doc.is_object() ? doc.get("mcpServers") : nullptr;
    if (!servers || !servers->is_object() || servers->as_object().empty()) {
        diags.push_back({"GOV-014", rel, 0, 0, "antigravity_mcp.json missing non-empty mcpServers object.",
                         "Define MCP server entries."});
        return;
    }
    for (const auto& [name, cfg] : servers->as_object()) {
        if (!cfg.is_object()) {
            diags.push_back(
                {"GOV-014", rel, 0, 0, "MCP server entry is not an object: " + name, "Fix mcpServers entry."});
            continue;
        }
        std::string cmd = cfg.get_string("command");
        if (cmd.empty() || is_stale_path(cmd) || !is_executable_regular_file(cmd)) {
            diags.push_back({"GOV-014", rel, 0, 0, "MCP server command missing, stale, or not executable: " + cmd,
                             "Point command to the built executable."});
        }
        const JsonValue* args = cfg.get("args");
        if (!args || !args->is_array() || args->as_array().empty()) {
            diags.push_back(
                {"GOV-014", rel, 0, 0, "MCP server missing non-empty args array: " + name, "Specify MCP server args."});
            continue;
        }
        for (const auto& arg : args->as_array()) {
            if (!arg.is_string() || is_stale_path(arg.as_string())) {
                diags.push_back({"GOV-014", rel, 0, 0, "MCP server args contains invalid or stale entry.",
                                 "Ensure all args are valid non-stale strings."});
            }
        }
    }
}

std::optional<std::string> extract_quoted_value(const std::string& rhs) {
    std::string t = trim_copy(rhs);
    if (t.size() < 2 || t.front() != '"' || t.back() != '"') return std::nullopt;
    return t.substr(1, t.size() - 2);
}

void validate_codex_mcp_toml(const std::filesystem::path& repo_root, std::vector<Diagnostic>& diags) {
    const std::string rel = "configs/codex_mcp.toml";
    std::error_code ec;
    if (!std::filesystem::exists(repo_root / rel, ec) && !ec) return;
    auto content = read_config_strict({repo_root, rel, false}, diags);
    if (!content.has_value()) return;
    if (is_stale_path(*content)) {
        diags.push_back({"GOV-014", rel, 0, 0, "Stale repository path reference in codex_mcp.toml.",
                         "Update paths in codex_mcp.toml to live locations."});
    }
    size_t section_count = 0;
    bool in_section = false;
    std::string cur_section;
    bool cur_command = false;
    bool cur_args = false;
    bool cur_enabled = false;

    auto finalize_section = [&]() {
        if (!in_section) return;
        if (!cur_command || !cur_args || !cur_enabled) {
            diags.push_back(
                {"GOV-014", rel, 0, 0,
                 "codex_mcp.toml section " + cur_section + " missing required command, args, or enabled=true fields.",
                 "Complete required fields in each [mcp_servers.*] section."});
        }
    };

    std::istringstream iss(*content);
    std::string line;
    while (std::getline(iss, line)) {
        std::string t = trim_copy(line);
        if (t.empty()) continue;
        if (t.front() == '[' && t.back() == ']') {
            finalize_section();
            if (t.rfind("[mcp_servers.", 0) == 0 && t.size() > 14) {
                in_section = true;
                cur_section = t;
                cur_command = false;
                cur_args = false;
                cur_enabled = false;
                ++section_count;
            } else {
                in_section = false;
                cur_section.clear();
                diags.push_back({"GOV-014", rel, 0, 0, "Unexpected TOML section header in codex_mcp.toml: " + t,
                                 "Use [mcp_servers.<name>] sections in codex_mcp.toml."});
            }
            continue;
        }
        size_t eq = t.find('=');
        if (eq == std::string::npos) continue;
        if (!in_section) {
            diags.push_back({"GOV-014", rel, 0, 0, "Key-value pair outside [mcp_servers.*] section in codex_mcp.toml.",
                             "Place all MCP server fields under a [mcp_servers.<name>] section."});
            continue;
        }
        std::string key = trim_copy(t.substr(0, eq));
        std::string val = trim_copy(t.substr(eq + 1));
        if (key == "command") {
            auto q = extract_quoted_value(val);
            if (!q.has_value() || q->empty() || is_stale_path(*q) || !is_executable_regular_file(*q)) {
                diags.push_back({"GOV-014", rel, 0, 0, "codex_mcp.toml command is missing, stale, or not executable.",
                                 "Point command to the built executable."});
            } else {
                cur_command = true;
            }
        } else if (key == "args") {
            if (val.size() >= 2 && val.front() == '[' && val.back() == ']' && val.find('"') != std::string::npos) {
                cur_args = true;
            } else {
                diags.push_back({"GOV-014", rel, 0, 0, "codex_mcp.toml args must be a non-empty string array.",
                                 "Fix args array in codex_mcp.toml."});
            }
        } else if (key == "enabled") {
            if (val == "true") {
                cur_enabled = true;
            } else {
                diags.push_back({"GOV-014", rel, 0, 0, "codex_mcp.toml enabled must be true.",
                                 "Set enabled = true in codex_mcp.toml."});
            }
        }
    }
    finalize_section();
    if (section_count == 0) {
        diags.push_back({"GOV-014", rel, 0, 0,
                         "codex_mcp.toml missing required [mcp_servers.*], command, args, or enabled=true fields.",
                         "Complete required fields in codex_mcp.toml."});
    }
}

void validate_git_pre_commit(const std::filesystem::path& repo_root, std::vector<Diagnostic>& diags) {
    const std::string rel = "configs/git-pre-commit";
    std::error_code ec;
    if (!std::filesystem::exists(repo_root / rel, ec) && !ec) return;
    auto content = read_config_strict({repo_root, rel, true}, diags);
    if (!content.has_value()) return;
    std::istringstream iss(*content);
    std::string first_line;
    std::getline(iss, first_line);
    if (trim_copy(first_line) != "#!/bin/sh") {
        diags.push_back({"GOV-014", rel, 0, 0, "git-pre-commit must begin with #!/bin/sh.",
                         "Add #!/bin/sh shebang to git-pre-commit."});
    }
    bool saw_exec = false;
    std::string line;
    while (std::getline(iss, line)) {
        std::string t = trim_copy(line);
        if (t.empty()) continue;
        auto tokens = split_ws(t);
        if (!tokens.empty() && tokens[0] == "exec") {
            saw_exec = true;
            tokens.erase(tokens.begin());
            validate_gate_invocation(repo_root, rel, tokens, false, diags);
        }
    }
    if (!saw_exec) {
        diags.push_back({"GOV-014", rel, 0, 0, "git-pre-commit missing exec invocation of lastelle-gate.",
                         "Invoke lastelle-gate --scan with exec in git-pre-commit."});
    }
}

}

std::vector<Diagnostic> check_repo_configs(const std::string& repo_root) {
    std::vector<Diagnostic> diags;
    std::error_code ec;
    std::filesystem::path raw(repo_root);
    if (!std::filesystem::exists(raw, ec) || ec || !std::filesystem::is_directory(raw, ec) || ec) {
        diags.push_back({"GOV-014", repo_root, 0, 0, "Invalid repository root for config check (failing closed).",
                         "Pass a valid repository directory path."});
        return diags;
    }
    std::filesystem::path root = std::filesystem::canonical(raw, ec);
    if (ec) {
        diags.push_back({"GOV-014", repo_root, 0, 0, "Unable to canonicalize repository root (failing closed).",
                         "Verify directory permissions."});
        return diags;
    }
    validate_hooks_json(root, diags);
    validate_antigravity_mcp_json(root, diags);
    validate_codex_mcp_toml(root, diags);
    validate_git_pre_commit(root, diags);
    return diags;
}

}
