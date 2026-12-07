# Lastelle AI — Daily Brief (`daily_brief`) Engineering Standard & Runbook

**Copyright © 2026 Lastelle AI — All Rights Reserved (100% Proprietary).**

This repository houses **The Lastelle Brief**, Lastelle AI's hardened C++20 federal procurement intelligence engine, prime/subprime FAR 52.219-9 quota tracker, and internal newspaper mailer, governed end-to-end by its embedded `governance/` harness (`./governance/bin/lastelle-gate`).

---

## 1. Non-Negotiable Governance Rules

- **Replicated, portable governance:** Every build, scan, format check, symbol isolation check, config validation, and static analysis run uses `./governance/bin/lastelle-gate` and `./policy/controls.json` with zero host-specific absolute paths.
- **Dune Organic Architecture (`ARCH-001`..`ARCH-006`, `GOV-004`, `GOV-005`):**
  - `src/framework/` owns shared types, RFC 8259 JSON, PQC `SHA3-512`/`KMAC256-512` audit ledger, config loader, `libcurl` HTTP/SMTP transport, and SQLite WAL storage.
  - `src/features/<name>/` owns isolated product features (`prime_radar`, `sam_radar`, `vetting_engine`, `broadsheet`, `mailer`, `pitch_builder`), compiled with strict per-feature `-I` flags and verified via `llvm-nm`.
  - `src/app/` is the thin CLI composition root (`main.cpp`).
- **Zero-slop invariants:** Zero code comments (`GOV-008`), zero diagnostic suppressions (`GOV-012`), zero timer hacks (`GOV-007`), zero unsolicited Markdown files outside `AGENTS.md` and `FEATURE_MAP.md` (`GOV-009`), and `max_includes_per_file: 16` (`GOV-010`).
- **Secrets handling:** All API keys and mail credentials are read strictly from runtime process environment variables (`SAM_API_KEY`, `ALERT_EMAIL`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`, `RESEND_API_KEY`, `RESEND_FROM`, `LASTELLE_UEI`, `LASTELLE_CAGE`, `LASTELLE_AUDIT_KEY_FILE`). No secret files are stored in the repository.
- **Approved external C headers (`GOV-006`, `IP-001`):** `sqlite3.h` (Public Domain) and `curl/curl.h` (MIT/curl).

---

## 2. Build & Verification Commands

```sh
make -C governance all
make -j8 test
```

`make test` executes:
1. Release (`bin/lastelle-brief`) and fatal ASan+UBSan (`bin/test_daily_brief`) builds (`clang++ -std=c++20 -Wall -Wextra -Werror -pedantic`).
2. Full test suite under `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`.
3. `./governance/bin/lastelle-gate --scan . --policy policy/controls.json`
4. `./governance/bin/lastelle-gate --check-symbols build/rel` and `build/san`
5. `./governance/bin/lastelle-gate --check-config . --policy policy/controls.json`
6. `./governance/bin/lastelle-gate --check-format .`
7. `./governance/bin/lastelle-gate --analyze .`

---

## 3. Runtime CLI Usage

```sh
./bin/lastelle-brief scan --email
./bin/lastelle-brief scan --prime-only
./bin/lastelle-brief preview
./bin/lastelle-brief list --min-score 50
./bin/lastelle-brief pitch PRIME-<award_id>
./bin/lastelle-brief status PRIME-<award_id> contacted
```
