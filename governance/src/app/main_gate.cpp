#include "abstraction_gate.hpp"
#include "antipattern_gate.hpp"
#include "audit_ledger.hpp"
#include "boundary_gate.hpp"
#include "comment_gate.hpp"
#include "config_gate.hpp"
#include "format_gate.hpp"
#include "fs_gate.hpp"
#include "module_graph_gate.hpp"
#include "sandbox_gate.hpp"
#include "static_analysis_gate.hpp"
#include "timer_gate.hpp"

#include <filesystem>
#include <iostream>
#include <set>

namespace {

constexpr size_t kMaxHookPayloadBytes = size_t{4} * 1024 * 1024;

bool is_ignored_dir(const std::string& name) {
    return name == ".git" || name == "build" || name == "bin" || name == "node_modules" || name == ".venv" ||
           name == "venv" || name == "__pycache__" || name == "governance";
}

bool is_blank(const std::string& s) {
    for (char c : s) {
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') return false;
    }
    return true;
}

std::string quote_shell_arg_single(const std::string& arg) {
    std::string out = "'";
    for (char c : arg) {
        if (c == '\'') {
            out += "'\\''";
        } else {
            out.push_back(c);
        }
    }
    out.push_back('\'');
    return out;
}

std::string build_quoted_argv_command(const std::vector<std::string>& args) {
    std::string out;
    for (size_t i = 0; i < args.size(); ++i) {
        if (i > 0) out.push_back(' ');
        out += quote_shell_arg_single(args[i]);
    }
    return out;
}

lastelle::JsonValue make_hook_deny(const std::string& reason) {
    lastelle::JsonObject deny;
    deny["decision"] = "deny";
    deny["reason"] = reason;
    return lastelle::JsonValue(std::move(deny));
}

lastelle::JsonValue make_hook_allow() {
    lastelle::JsonObject allow;
    allow["decision"] = "allow";
    return lastelle::JsonValue(std::move(allow));
}

std::vector<std::string> collect_diag_ids(const std::vector<lastelle::Diagnostic>& diags) {
    std::set<std::string> unique_ids;
    for (const auto& d : diags) {
        if (!d.control_id.empty()) unique_ids.insert(d.control_id);
    }
    return std::vector<std::string>(unique_ids.begin(), unique_ids.end());
}

struct HookEvalResult {
    std::string decision = "deny";
    std::string reason;
    std::string tool = "unknown";
    std::string target;
    std::string stage = "evaluate";
    std::string error_class = "none";
    std::vector<std::string> gov_ids;
};

struct BoundedReadResult {
    std::string payload;
    bool exceeded_limit = false;
};

BoundedReadResult read_stdin_bounded(size_t max_bytes) {
    BoundedReadResult res;
    char buf[4096];
    while (std::cin.good()) {
        std::cin.read(buf, sizeof(buf));
        std::streamsize got = std::cin.gcount();
        if (got <= 0) break;
        if (res.payload.size() + static_cast<size_t>(got) > max_bytes) {
            res.exceeded_limit = true;
            break;
        }
        res.payload.append(buf, static_cast<size_t>(got));
    }
    return res;
}

std::vector<lastelle::Diagnostic> evaluate_source_content(const std::string& content, const std::string& rel_path,
                                                          const lastelle::Policy& policy) {
    std::vector<lastelle::Diagnostic> all;
    auto append = [&](std::vector<lastelle::Diagnostic> d) { all.insert(all.end(), d.begin(), d.end()); };
    append(lastelle::check_comments_in_text(content, rel_path));
    append(lastelle::check_boundaries_in_text(content, rel_path, policy));
    append(lastelle::check_timers_in_text(content, rel_path, policy));
    append(lastelle::check_antipatterns_in_text(content, rel_path, policy));
    append(lastelle::check_abstractions_in_text(content, rel_path, policy));
    return all;
}

std::vector<lastelle::Diagnostic> evaluate_file_content(const std::string& content, const std::string& rel_path,
                                                        const lastelle::Policy& policy) {
    std::vector<lastelle::Diagnostic> all = lastelle::check_markdown_file(rel_path, policy);
    auto src_diags = evaluate_source_content(content, rel_path, policy);
    all.insert(all.end(), src_diags.begin(), src_diags.end());
    return all;
}

void collect_scan_files(const std::filesystem::path& root, const std::filesystem::path& cur_dir,
                        std::set<std::filesystem::path>& files, std::vector<lastelle::Diagnostic>& all) {
    std::error_code ec;
    std::filesystem::directory_iterator it(cur_dir, ec);
    if (ec) {
        std::string rel = cur_dir == root ? root.string() : cur_dir.lexically_relative(root).generic_string();
        all.push_back({"GOV-014", rel, 0, 0, "Unable to traverse scan directory (failing closed): " + ec.message(),
                       "Restore read permissions."});
        return;
    }
    std::filesystem::directory_iterator end;
    while (it != end) {
        const auto& entry = *it;
        std::filesystem::path entry_path = entry.path();
        std::filesystem::path rel_p = entry_path.lexically_relative(root);
        std::string fname = entry_path.filename().string();
        bool at_top_level = (cur_dir == root);

        ec.clear();
        bool is_link = entry.is_symlink(ec);
        if (ec) {
            all.push_back({"GOV-014", rel_p.generic_string(), 0, 0,
                           "Failed to inspect entry (failing closed): " + ec.message(), "Restore read permissions."});
        } else if (!is_link) {
            ec.clear();
            bool is_dir = entry.is_directory(ec);
            if (ec) {
                all.push_back({"GOV-014", rel_p.generic_string(), 0, 0,
                               "Failed to inspect directory (failing closed): " + ec.message(),
                               "Restore read permissions."});
            } else if (is_dir) {
                if (!(at_top_level && is_ignored_dir(fname))) {
                    collect_scan_files(root, entry_path, files, all);
                }
            } else {
                ec.clear();
                bool is_reg = entry.is_regular_file(ec);
                if (ec) {
                    all.push_back({"GOV-014", rel_p.generic_string(), 0, 0,
                                   "Failed to inspect file (failing closed): " + ec.message(),
                                   "Restore read permissions."});
                } else if (is_reg) {
                    files.insert(entry_path);
                }
            }
        }

        ec.clear();
        it.increment(ec);
        if (ec) {
            all.push_back({"GOV-014", rel_p.generic_string(), 0, 0,
                           "Directory traversal failed (failing closed): " + ec.message(),
                           "Restore read permissions."});
            break;
        }
    }
}

void check_build_dir_symbols(const std::filesystem::path& repo_root, const std::filesystem::path& build_dir,
                             const std::string& rel_label, bool required, bool require_app_objs,
                             std::vector<lastelle::Diagnostic>& all) {
    std::error_code ec;
    bool dir_exists = std::filesystem::exists(build_dir, ec);
    if (ec) {
        all.push_back({"GOV-014", rel_label, 0, 0,
                       "Unable to inspect build directory (failing closed): " + ec.message(),
                       "Restore read permissions."});
        return;
    }
    if (!dir_exists) {
        if (required) {
            all.push_back({"GOV-014", rel_label, 0, 0,
                           "Missing compiled object directory " + rel_label +
                               " (failing closed); symbol isolation cannot be verified on an unbuilt tree.",
                           "Run 'make' before running --scan so nm verifies fresh compiled objects."});
        }
        return;
    }

    if (required) {
        auto fresh_diags =
            lastelle::verify_repo_object_freshness(repo_root.string(), require_app_objs, build_dir.string());
        all.insert(all.end(), fresh_diags.begin(), fresh_diags.end());
    }

    std::filesystem::path feats = build_dir / "features";
    bool feats_exists = std::filesystem::exists(feats, ec);
    if (ec) {
        all.push_back({"GOV-014", rel_label + "/features", 0, 0,
                       "Unable to inspect build features directory (failing closed): " + ec.message(),
                       "Restore read permissions."});
        return;
    }
    if (feats_exists) {
        auto sym_diags = lastelle::verify_object_symbol_isolation(build_dir.string());
        all.insert(all.end(), sym_diags.begin(), sym_diags.end());
    } else if (required) {
        all.push_back({"GOV-014", rel_label + "/features", 0, 0,
                       "Missing compiled feature objects in " + rel_label + "/features (failing closed).",
                       "Run 'make' before running --scan."});
    }
}

std::vector<lastelle::Diagnostic> scan_directory(const std::string& root_arg, const lastelle::Policy& policy) {
    std::vector<lastelle::Diagnostic> all;
    std::error_code ec;
    std::filesystem::path raw_root(root_arg);
    if (!std::filesystem::exists(raw_root, ec)) {
        all.push_back(
            {"GOV-014", root_arg, 0, 0, "Scan target does not exist.", "Pass a valid file or directory path."});
        return all;
    }

    std::filesystem::path root = std::filesystem::canonical(raw_root, ec);
    if (ec) {
        all.push_back({"GOV-014", root_arg, 0, 0, "Unable to canonicalize scan target: " + ec.message(),
                       "Verify path permissions."});
        return all;
    }

    if (std::filesystem::is_regular_file(root, ec)) {
        auto content = lastelle::read_regular_file_bytes(root.string());
        if (!content.ok) {
            all.push_back(
                {"GOV-014", root_arg, 0, 0, "Unreadable scan target (failing closed).", "Restore read permissions."});
            return all;
        }
        return evaluate_file_content(content.content, root.filename().string(), policy);
    }

    auto graph_report = lastelle::analyze_module_graph(root.string(), policy);
    all.insert(all.end(), graph_report.diagnostics.begin(), graph_report.diagnostics.end());

    bool require_symbols = lastelle::repo_requires_symbol_verification(root.string());
    check_build_dir_symbols(root, root / "build/rel", "build/rel", require_symbols, true, all);

    std::error_code san_ec;
    bool san_exists = std::filesystem::exists(root / "build/san", san_ec);
    if (san_ec) {
        all.push_back({"GOV-014", "build/san", 0, 0,
                       "Unable to inspect build/san (failing closed): " + san_ec.message(),
                       "Restore read permissions."});
    } else if (san_exists) {
        check_build_dir_symbols(root, root / "build/san", "build/san", require_symbols, false, all);
    }

    std::set<std::filesystem::path> files;
    collect_scan_files(root, root, files, all);

    for (const auto& f : files) {
        std::string rel = f.lexically_relative(root).generic_string();
        auto content = lastelle::read_regular_file_bytes(f.string());
        if (!content.ok) {
            all.push_back({"GOV-014", rel, 0, 0, "Unreadable file during governance scan (failing closed).",
                           "Restore read permissions."});
            continue;
        }
        auto diags = evaluate_file_content(content.content, rel, policy);
        all.insert(all.end(), diags.begin(), diags.end());
    }
    return all;
}

bool is_known_readonly_tool(const std::string& name) {
    return name == "read_file" || name == "view_file" || name == "view_file_outline" || name == "view_code_item" ||
           name == "list_dir" || name == "find_by_name" || name == "grep_search" || name == "list_resources" ||
           name == "read_resource" || name == "search_web";
}

struct EditMergeSpec {
    std::string existing;
    std::string target;
    std::string replacement;
};

std::string apply_edit_merge(const EditMergeSpec& spec) {
    if (spec.target.empty()) {
        return spec.existing + "\n" + spec.replacement;
    }
    std::string out;
    out.reserve(spec.existing.size() + spec.replacement.size());
    size_t pos = 0;
    size_t found = 0;
    bool matched = false;
    while ((found = spec.existing.find(spec.target, pos)) != std::string::npos) {
        out.append(spec.existing, pos, found - pos);
        out.append(spec.replacement);
        pos = found + spec.target.size();
        matched = true;
    }
    if (!matched) return spec.replacement;
    out.append(spec.existing, pos, spec.existing.size() - pos);
    return out;
}

HookEvalResult evaluate_hook_payload(const lastelle::JsonValue& payload, const std::string& workspace_override,
                                     const lastelle::Policy& policy) {
    if (!payload.is_object()) {
        return {"deny",     "[GOV-014] PreToolUse payload must be a JSON object; failing closed.",
                "unknown",  "",
                "schema",   "schema_error",
                {"GOV-014"}};
    }

    const lastelle::JsonValue* tc = payload.get("toolCall");
    if (!tc || !tc->is_object()) {
        return {"deny",     "[GOV-014] Missing toolCall object in PreToolUse payload; failing closed.",
                "unknown",  "",
                "schema",   "schema_error",
                {"GOV-014"}};
    }

    std::string tool_name = tc->get_string("name");
    if (tool_name.empty()) {
        return {"deny",     "[GOV-014] Missing toolCall.name in PreToolUse payload; failing closed.",
                "unknown",  "",
                "schema",   "schema_error",
                {"GOV-014"}};
    }

    const lastelle::JsonValue* args = tc->get("args");
    if (!args || !args->is_object()) {
        return {"deny",     "[GOV-014] Missing toolCall.args object in PreToolUse payload; failing closed.",
                tool_name,  "",
                "schema",   "schema_error",
                {"GOV-014"}};
    }

    std::string workspace = workspace_override;
    if (workspace.empty()) {
        auto ws_list = payload.get_string_array("workspacePaths");
        if (!ws_list.empty())
            workspace = ws_list.front();
        else
            workspace = payload.get_string("cwd");
    }

    std::string target;
    std::vector<lastelle::Diagnostic> diags;
    if (tool_name == "run_command") {
        const auto* cmd_val = args->get("CommandLine");
        if (!cmd_val || !cmd_val->is_string() || is_blank(cmd_val->as_string())) {
            return {"deny",     "[GOV-014] run_command missing non-empty CommandLine; failing closed.",
                    tool_name,  "",
                    "schema",   "schema_error",
                    {"GOV-014"}};
        }
        target = cmd_val->as_string();
        diags = lastelle::check_command_in_workspace({target, workspace}, policy);
    } else if (tool_name == "write_file" || tool_name == "edit_file") {
        const auto* path_val = args->get("Path");
        if (!path_val || !path_val->is_string() || is_blank(path_val->as_string())) {
            return {"deny",     "[GOV-014] " + tool_name + " missing non-empty Path; failing closed.",
                    tool_name,  "",
                    "schema",   "schema_error",
                    {"GOV-014"}};
        }
        std::string target_path = path_val->as_string();
        target = target_path;
        diags = lastelle::check_write_target(target_path, workspace, policy);

        const char* body_key = (tool_name == "write_file") ? "Content" : "Replacement";
        const auto* body_val = args->get(body_key);
        if (!body_val || !body_val->is_string()) {
            return {
                "deny",     std::string("[GOV-014] ") + tool_name + " missing " + body_key + " string; failing closed.",
                tool_name,  target,
                "schema",   "schema_error",
                {"GOV-014"}};
        }

        std::string rel = target_path;
        std::filesystem::path resolved_target(target_path);
        if (!workspace.empty()) {
            std::error_code ec;
            std::filesystem::path ws_p = std::filesystem::weakly_canonical(workspace, ec);
            if (!ec && !ws_p.empty()) {
                std::filesystem::path raw_tp =
                    resolved_target.is_absolute() ? resolved_target : (ws_p / resolved_target);
                std::filesystem::path canon_tp = std::filesystem::weakly_canonical(raw_tp, ec);
                resolved_target = (!ec && !canon_tp.empty()) ? canon_tp : raw_tp.lexically_normal();
                rel = resolved_target.lexically_relative(ws_p).generic_string();
            }
        }
        std::string eval_content = body_val->as_string();
        if (tool_name == "edit_file" && diags.empty()) {
            auto existing = lastelle::read_regular_file_bytes(resolved_target.string());
            if (existing.ok) {
                const auto* target_val = args->get("Target");
                std::string target_str = (target_val && target_val->is_string()) ? target_val->as_string() : "";
                eval_content = apply_edit_merge({existing.content, target_str, body_val->as_string()});
            }
        }
        auto content_diags = evaluate_source_content(eval_content, rel, policy);
        diags.insert(diags.end(), content_diags.begin(), content_diags.end());
    } else if (!is_known_readonly_tool(tool_name)) {
        return {"deny",
                "[GOV-014] Unrecognized toolCall.name '" + tool_name + "' in PreToolUse payload; failing closed.",
                tool_name,
                "",
                "schema",
                "unknown_tool",
                {"GOV-014"}};
    }

    if (!diags.empty()) {
        std::string reason =
            "Lastelle Governance Gate denied " + tool_name + " (" + std::to_string(diags.size()) + " violation(s)): ";
        size_t limit = std::min<size_t>(diags.size(), 3);
        for (size_t i = 0; i < limit; ++i) {
            if (i > 0) reason += " | ";
            reason += diags[i].format();
        }
        return {"deny", reason, tool_name, target, "policy_check", "policy_violation", collect_diag_ids(diags)};
    }

    return {"allow", "", tool_name, target, "policy_check", "none", {}};
}

void print_usage() {
    std::cerr << "Usage:\n"
              << "  lastelle-gate --scan <path> [--policy <controls.json>] [--json] [--telemetry-log <jsonl>] "
                 "[--telemetry-stderr]\n"
              << "  lastelle-gate --graph <repo_dir> [--policy <controls.json>] [--telemetry-log <jsonl>] "
                 "[--telemetry-stderr]\n"
              << "  lastelle-gate --check-symbols <build_dir> [--telemetry-log <jsonl>] [--telemetry-stderr]\n"
              << "  lastelle-gate --check-format <repo_dir> [--json] [--telemetry-log <jsonl>] [--telemetry-stderr]\n"
              << "  lastelle-gate --check-config <repo_dir> [--policy <controls.json>] [--json] [--telemetry-log "
                 "<jsonl>] [--telemetry-stderr]\n"
              << "  lastelle-gate --analyze <repo_dir> [--json] [--telemetry-log <jsonl>] [--telemetry-stderr]\n"
              << "  lastelle-gate --verify-audit <jsonl> [--audit-key-file <key>] [--json] [--telemetry-log <jsonl>] "
                 "[--telemetry-stderr]\n"
              << "  lastelle-gate --sandbox-exec --workspace <dir> [--policy <controls.json>] [--allow-network] "
                 "[--audit-log <jsonl>] [--audit-key-file <key>] [--json] [--telemetry-log <jsonl>] "
                 "[--telemetry-stderr] -- <prog> [args...]\n"
              << "  lastelle-gate --hook [--policy <controls.json>] [--workspace <dir>] [--audit-log <jsonl>] "
                 "[--audit-key-file <key>] [--telemetry-log <jsonl>] [--telemetry-stderr]\n";
}

int run_cli(int argc, char** argv) {
    int64_t start_us = lastelle::monotonic_now_us();
    std::string mode;
    std::string scan_target = ".";
    lastelle::TelemetrySinkConfig telemetry_cfg;
    try {
        std::string policy_path;
        std::string workspace_override;
        lastelle::AuditSinkConfig audit_cfg;
        std::vector<std::string> sandbox_argv;
        bool allow_network = false;
        bool json_out = false;

        for (int i = 1; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--") {
                for (int k = i + 1; k < argc; ++k) {
                    sandbox_argv.emplace_back(argv[k]);
                }
                break;
            }
            if (arg == "--hook") {
                mode = "hook";
            } else if (arg == "--sandbox-exec") {
                mode = "sandbox-exec";
            } else if (arg == "--allow-network") {
                allow_network = true;
            } else if (arg == "--scan" && i + 1 < argc) {
                mode = "scan";
                scan_target = argv[++i];
            } else if (arg == "--graph" && i + 1 < argc) {
                mode = "graph";
                scan_target = argv[++i];
            } else if (arg == "--check-symbols" && i + 1 < argc) {
                mode = "symbols";
                scan_target = argv[++i];
            } else if (arg == "--check-format" && i + 1 < argc) {
                mode = "format";
                scan_target = argv[++i];
            } else if (arg == "--check-config" && i + 1 < argc) {
                mode = "config";
                scan_target = argv[++i];
            } else if (arg == "--analyze" && i + 1 < argc) {
                mode = "analyze";
                scan_target = argv[++i];
            } else if (arg == "--verify-audit" && i + 1 < argc) {
                mode = "verify-audit";
                scan_target = argv[++i];
            } else if (arg == "--policy" && i + 1 < argc) {
                policy_path = argv[++i];
            } else if (arg == "--workspace" && i + 1 < argc) {
                workspace_override = argv[++i];
            } else if (arg == "--audit-log" && i + 1 < argc) {
                audit_cfg.log_path = argv[++i];
            } else if (arg == "--audit-key-file" && i + 1 < argc) {
                audit_cfg.key_file_path = argv[++i];
            } else if (arg == "--telemetry-log" && i + 1 < argc) {
                telemetry_cfg.log_path = argv[++i];
            } else if (arg == "--telemetry-stderr") {
                telemetry_cfg.emit_stderr = true;
            } else if (arg == "--json") {
                json_out = true;
            } else if (arg == "-h" || arg == "--help") {
                print_usage();
                return 0;
            } else {
                std::cerr << "unknown argument: " << arg << '\n';
                print_usage();
                return 2;
            }
        }

        if (mode.empty()) {
            print_usage();
            return 2;
        }
        if (mode != "sandbox-exec" && (!sandbox_argv.empty() || allow_network)) {
            std::cerr << "--allow-network and '-- <prog>' are only supported with --sandbox-exec\n";
            return 2;
        }
        if (mode != "hook" && mode != "sandbox-exec" && !audit_cfg.log_path.empty()) {
            std::cerr << "--audit-log is only supported with --hook or --sandbox-exec\n";
            return 2;
        }
        if (mode != "hook" && mode != "verify-audit" && mode != "sandbox-exec" && !audit_cfg.key_file_path.empty()) {
            std::cerr << "--audit-key-file is only supported with --hook, --sandbox-exec, or --verify-audit\n";
            return 2;
        }
        if ((mode == "hook" || mode == "sandbox-exec") && !audit_cfg.key_file_path.empty() &&
            audit_cfg.log_path.empty()) {
            std::cerr << "--audit-key-file requires --audit-log in --" << mode << " mode\n";
            return 2;
        }

        struct ModeTelemetrySpec {
            std::string decision;
            std::string stage;
            std::string error_class;
            std::vector<std::string> gov_ids;
            std::string message;
        };

        auto emit_mode_telemetry = [&](const ModeTelemetrySpec& spec) {
            std::string telem_err;
            int64_t dur = std::max<int64_t>(0, lastelle::monotonic_now_us() - start_us);
            lastelle::TelemetryEvent ev{
                "lastelle-gate", mode,         spec.stage, spec.error_class, spec.decision, mode,
                scan_target,     spec.gov_ids, dur,        spec.message};
            if (!lastelle::emit_telemetry_event(telemetry_cfg, ev, telem_err)) {
                std::cerr << "[GOV-014] telemetry sink error: " << telem_err << '\n';
                return false;
            }
            return true;
        };

        if (mode == "sandbox-exec") {
            if (workspace_override.empty() || sandbox_argv.empty()) {
                std::cerr << "--sandbox-exec requires --workspace <dir> and '-- <prog> [args...]'\n";
                return 2;
            }
            scan_target = build_quoted_argv_command(sandbox_argv);
            lastelle::validate_audit_sink(audit_cfg);
            lastelle::Policy policy =
                policy_path.empty() ? lastelle::Policy::defaults() : lastelle::Policy::load_file(policy_path);

            auto pre_diags = lastelle::check_command_in_workspace({scan_target, workspace_override}, policy);
            if (!pre_diags.empty()) {
                auto ids = collect_diag_ids(pre_diags);
                std::string detail = pre_diags.front().format();
                int64_t dur = std::max<int64_t>(0, lastelle::monotonic_now_us() - start_us);
                lastelle::append_audit_record(audit_cfg, {"lastelle-gate", sandbox_argv.front(), "sandbox-exec", "deny",
                                                          scan_target, ids, dur, detail});
                (void)emit_mode_telemetry({"deny", "preflight_ast", "policy_violation", ids, detail});
                if (json_out) {
                    lastelle::JsonArray arr;
                    for (const auto& d : pre_diags)
                        arr.push_back(d.to_json());
                    lastelle::JsonObject obj;
                    obj["decision"] = "deny";
                    obj["stage"] = "preflight_ast";
                    obj["exit_code"] = static_cast<int64_t>(1);
                    obj["violations"] = lastelle::JsonValue(std::move(arr));
                    std::cout << lastelle::JsonValue(std::move(obj)).dump() << '\n';
                } else {
                    for (const auto& d : pre_diags)
                        std::cerr << d.format() << '\n';
                }
                return 1;
            }

            auto sbx_res = lastelle::execute_sandboxed(
                {workspace_override, {}, sandbox_argv, "", allow_network, !json_out}, policy);
            int64_t dur = std::max<int64_t>(0, lastelle::monotonic_now_us() - start_us);
            bool ok = sbx_res.launched && sbx_res.exited_normally && sbx_res.exit_code == 0;
            std::string decision = ok ? "allow" : (sbx_res.sandbox_denied || !sbx_res.launched ? "deny" : "failed");
            std::string stage = !sbx_res.launched ? "sandbox_setup" : "kernel_sandbox";
            std::string err_cls = ok ? "none" : (sbx_res.sandbox_denied ? "sandbox_violation" : "command_failed");
            std::vector<std::string> ids;
            if (!ok) {
                ids.push_back(sbx_res.error_control_id.empty() ? "GOV-014" : sbx_res.error_control_id);
            }
            std::string detail =
                ok ? "exit=0" : (sbx_res.stderr_text.empty() ? sbx_res.error_message : sbx_res.stderr_text);

            lastelle::append_audit_record(audit_cfg, {"lastelle-gate", sandbox_argv.front(), "sandbox-exec", decision,
                                                      scan_target, ids, dur, detail});
            bool telem_ok = emit_mode_telemetry({decision, stage, err_cls, ids, detail});

            if (json_out) {
                lastelle::JsonObject obj;
                obj["decision"] = decision;
                obj["stage"] = stage;
                obj["launched"] = sbx_res.launched;
                obj["sandbox_denied"] = sbx_res.sandbox_denied;
                obj["exit_code"] = static_cast<int64_t>(sbx_res.exit_code);
                obj["stdout"] = sbx_res.stdout_text;
                obj["stderr"] = sbx_res.stderr_text;
                obj["message"] = sbx_res.error_message;
                std::cout << lastelle::JsonValue(std::move(obj)).dump() << '\n';
            } else if (!sbx_res.launched) {
                std::cerr << "[" << (sbx_res.error_control_id.empty() ? "GOV-014" : sbx_res.error_control_id) << "] "
                          << sbx_res.error_message << '\n';
            }

            if (!telem_ok) return 1;
            if (!sbx_res.launched) return 1;
            return sbx_res.exit_code;
        }

        if (mode == "hook") {
            HookEvalResult eval;
            auto bounded = read_stdin_bounded(kMaxHookPayloadBytes);
            if (bounded.exceeded_limit) {
                eval = {"deny",       "[GOV-014] PreToolUse hook payload exceeds 4 MiB limit; failing closed.",
                        "unknown",    "",
                        "stdin_read", "payload_too_large",
                        {"GOV-014"}};
            } else if (is_blank(bounded.payload)) {
                eval = {"deny",       "[GOV-014] Empty PreToolUse hook payload; failing closed.",
                        "unknown",    "",
                        "stdin_read", "empty_payload",
                        {"GOV-014"}};
            } else {
                try {
                    lastelle::Policy policy =
                        policy_path.empty() ? lastelle::Policy::defaults() : lastelle::Policy::load_file(policy_path);
                    lastelle::JsonValue payload = lastelle::JsonValue::parse(bounded.payload);
                    eval = evaluate_hook_payload(payload, workspace_override, policy);
                } catch (const std::exception& ex) {
                    eval = {"deny",
                            std::string("[GOV-014] PreToolUse hook error (failing closed): ") + ex.what(),
                            "unknown",
                            "",
                            "parse_or_policy",
                            "runtime_exception",
                            {"GOV-014"}};
                }
            }

            int64_t eval_dur = std::max<int64_t>(0, lastelle::monotonic_now_us() - start_us);
            if (!audit_cfg.log_path.empty()) {
                try {
                    lastelle::append_audit_record(audit_cfg, {"lastelle-gate", eval.tool, "hook", eval.decision,
                                                              eval.target, eval.gov_ids, eval_dur, eval.reason});
                } catch (const std::exception& ex) {
                    eval.decision = "deny";
                    eval.reason = std::string("[GOV-014] Audit ledger write failed (failing closed): ") + ex.what();
                    eval.stage = "audit_append";
                    eval.error_class = "audit_io";
                    eval.gov_ids = {"GOV-014"};
                }
            }

            std::string telem_err;
            int64_t total_dur = std::max<int64_t>(0, lastelle::monotonic_now_us() - start_us);
            lastelle::TelemetryEvent ev{"lastelle-gate", "hook",      eval.stage,   eval.error_class, eval.decision,
                                        eval.tool,       eval.target, eval.gov_ids, total_dur,        eval.reason};
            if (!lastelle::emit_telemetry_event(telemetry_cfg, ev, telem_err)) {
                eval.decision = "deny";
                eval.reason = std::string("[GOV-014] Telemetry sink write failed (failing closed): ") + telem_err;
            }

            if (eval.decision == "allow") {
                std::cout << make_hook_allow().dump() << '\n';
            } else {
                std::cout << make_hook_deny(eval.reason).dump() << '\n';
            }
            return 0;
        }

        if (mode == "verify-audit") {
            if (!policy_path.empty()) {
                std::cerr << "--policy is not supported with --verify-audit\n";
                return 2;
            }
            audit_cfg.log_path = scan_target;
            auto res = lastelle::verify_audit_ledger(audit_cfg);
            std::vector<std::string> ids = res.valid ? std::vector<std::string>{} : std::vector<std::string>{"GOV-014"};
            bool telem_ok =
                emit_mode_telemetry({res.valid ? "valid" : "invalid", res.valid ? "verify_audit" : res.error_stage,
                                     res.valid ? "none" : "audit_integrity_error", ids, res.error_message});
            if (json_out) {
                std::cout << res.to_json().dump() << '\n';
            } else if (!res.valid) {
                std::cerr << "[GOV-014] audit verification failed (" << res.error_stage << "): " << res.error_message
                          << '\n';
            } else {
                std::cout << "audit valid (" << res.entry_count << " entries, sha3-512"
                          << (res.authenticated_kmac ? "+kmac256-512" : "") << ", head=" << res.head_hash << ")\n";
            }
            return (res.valid && telem_ok) ? 0 : 1;
        }

        if (mode == "symbols") {
            if (!policy_path.empty()) {
                std::cerr << "--policy is not supported with --check-symbols\n";
                return 2;
            }
            auto diags = lastelle::verify_object_symbol_isolation(scan_target);
            bool telem_ok = emit_mode_telemetry({diags.empty() ? "clean" : "violations", "symbols",
                                                 diags.empty() ? "none" : "policy_violation", collect_diag_ids(diags),
                                                 diags.empty() ? "" : diags.front().format()});
            for (const auto& d : diags)
                std::cerr << d.format() << '\n';
            return (diags.empty() && telem_ok) ? 0 : 1;
        }

        if (mode == "format" || mode == "analyze" || mode == "config") {
            if (mode != "config" && !policy_path.empty()) {
                std::cerr << "--policy is not supported with --" << (mode == "format" ? "check-format" : "analyze")
                          << '\n';
                return 2;
            }
            std::vector<lastelle::Diagnostic> diags;
            if (mode == "format") {
                diags = lastelle::check_repo_formatting(scan_target);
            } else if (mode == "config") {
                diags = lastelle::check_repo_configs(scan_target);
                if (!policy_path.empty()) {
                    try {
                        (void)lastelle::Policy::load_file(policy_path);
                    } catch (const std::exception& ex) {
                        diags.push_back(
                            {"GOV-014", policy_path, 0, 0,
                             std::string("Invalid policy file supplied via --policy (failing closed): ") + ex.what(),
                             "Pass a valid controls.json policy file."});
                    }
                }
            } else {
                diags = lastelle::analyze_repo_static(scan_target);
            }
            bool telem_ok = emit_mode_telemetry({diags.empty() ? "clean" : "violations", mode,
                                                 diags.empty() ? "none" : "policy_violation", collect_diag_ids(diags),
                                                 diags.empty() ? "" : diags.front().format()});
            if (json_out) {
                lastelle::JsonArray arr;
                for (const auto& d : diags)
                    arr.push_back(d.to_json());
                lastelle::JsonObject obj;
                obj["clean"] = diags.empty();
                obj["violation_count"] = static_cast<int64_t>(diags.size());
                obj["violations"] = lastelle::JsonValue(std::move(arr));
                std::cout << lastelle::JsonValue(std::move(obj)).dump() << '\n';
            } else {
                for (const auto& d : diags)
                    std::cerr << d.format() << '\n';
            }
            return (diags.empty() && telem_ok) ? 0 : 1;
        }

        lastelle::Policy policy =
            policy_path.empty() ? lastelle::Policy::defaults() : lastelle::Policy::load_file(policy_path);

        if (mode == "graph") {
            auto report = lastelle::analyze_module_graph(scan_target, policy);
            bool telem_ok = emit_mode_telemetry(
                {report.diagnostics.empty() ? "clean" : "violations", "graph",
                 report.diagnostics.empty() ? "none" : "policy_violation", collect_diag_ids(report.diagnostics),
                 report.diagnostics.empty() ? "" : report.diagnostics.front().format()});
            lastelle::JsonArray arr;
            for (const auto& d : report.diagnostics)
                arr.push_back(d.to_json());
            lastelle::JsonObject obj;
            obj["clean"] = report.diagnostics.empty();
            obj["graph"] = std::move(report.graph_json);
            obj["violations"] = lastelle::JsonValue(std::move(arr));
            std::cout << lastelle::JsonValue(std::move(obj)).dump() << '\n';
            return (report.diagnostics.empty() && telem_ok) ? 0 : 1;
        }

        auto diags = scan_directory(scan_target, policy);
        bool telem_ok = emit_mode_telemetry({diags.empty() ? "clean" : "violations", "scan",
                                             diags.empty() ? "none" : "policy_violation", collect_diag_ids(diags),
                                             diags.empty() ? "" : diags.front().format()});
        if (json_out) {
            lastelle::JsonArray arr;
            for (const auto& d : diags)
                arr.push_back(d.to_json());
            lastelle::JsonObject obj;
            obj["clean"] = diags.empty();
            obj["violation_count"] = static_cast<int64_t>(diags.size());
            obj["violations"] = lastelle::JsonValue(std::move(arr));
            std::cout << lastelle::JsonValue(std::move(obj)).dump() << '\n';
        } else {
            for (const auto& d : diags)
                std::cerr << d.format() << '\n';
        }
        return (diags.empty() && telem_ok) ? 0 : 1;
    } catch (const std::exception& ex) {
        std::string telem_err;
        int64_t dur = std::max<int64_t>(0, lastelle::monotonic_now_us() - start_us);
        lastelle::TelemetryEvent ev{"lastelle-gate",
                                    mode.empty() ? "cli" : mode,
                                    "fatal",
                                    "runtime_exception",
                                    "error",
                                    mode.empty() ? "cli" : mode,
                                    scan_target,
                                    {"GOV-014"},
                                    dur,
                                    ex.what()};
        (void)lastelle::emit_telemetry_event(telemetry_cfg, ev, telem_err);
        if (!telemetry_cfg.emit_stderr) {
            std::cerr << "[GOV-014] fatal governance error: " << ex.what() << '\n';
        }
        return 1;
    }
}

}

int main(int argc, char** argv) {
    try {
        return run_cli(argc, argv);
    } catch (const std::exception& ex) {
        std::cerr << "[GOV-014] fatal governance error: " << ex.what() << '\n';
        return 1;
    }
}
