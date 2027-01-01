# Dokimasia Development & Release Flow

This document defines the standard development, code review, and release workflow for Dokimasia.

## Branching Model

- **`dev` is the staging branch:** Routine features, non-urgent bugfixes, and scheduled Dependabot updates merge into `dev` via pull requests. `dev` runs fast CI (`lint-and-unit`, `disposable-pg-suite`, CodeQL) without container publishing.
- **`main` is the release branch:** Promoting `dev -> main` runs multi-arch `docker-build` (`amd64` + `arm64`), `verify-bootstrap.sh`, and Trivy scans, publishing `:edge` and `:sha-<40hex>` images (`vYYYY.M.N[.P]` tags advance `:latest` as well).
- **Always promote `dev -> main` with a regular merge commit (never squash `dev -> main`):** Keeping `dev` in `main`'s history avoids repeat merge conflicts and preserves strict fast-forward checks.
- **Direct-to-`main` exceptions (`main -> dev` back-merge):** Urgent hotfixes, security Dependabot PRs targeting `main`, release version bumps, and standalone docs-only commits (§5) may target `main`, followed by a `main -> dev` merge PR.
- **Never develop directly in canonical `main` or `dev` checkouts.** Use isolated Git worktrees (`.worktrees/<id>`).

## Isolated Worktrees

Create an isolated worktree off `origin/dev` for every normal change (branch from `origin/main` only for direct hotfixes or standalone docs-only commits):

```bash
git worktree add -b feat/<id>-<slug> .worktrees/<id> origin/dev
```

Keep secrets (`.env`, `.env.portal`, `config/instance.toml`, `config/mailboxes/*.toml`) outside Git.

## Parallel Work Rules

| Combination | Parallel safe? | Rationale |
|---|---|---|
| Backend/portal feature + unrelated bugfix | **Yes** | Disjoint files |
| Two features changing both backend and portal | **No** | Semantic merge conflicts |
| Disjoint subsystems (portal vs. worker vs. rules) | **Yes** | Non-overlapping files |
| Two branches editing `compose.yaml` or overlays | **No** | Conflicting service definitions |
| Two branches adding SQL migrations in `deploy/sql/` | **No (unless numbers coordinated)** | Sequential migration numbers collide |

## Delivery Chain (4-Tier Cadence)

1. **Tier 0 — Inner coding loop (`<15s`):** Run `ruff check`, targeted `python3 -m unittest tests/test_<module>.py` (or `python3 scripts/test_disposable_pg.py --no-pg`), and `python3 scripts/eval_precision_recall.py --baseline tests/fixtures/eval_baseline_manifest.json` when touching detection/triage.
2. **Tier 1 — Feature / fix PR → `dev` (`~1–2m` CI):**
   ```bash
   ruff check dokimasia scripts tests
   python3 scripts/test_disposable_pg.py
   python3 scripts/oss_privacy_audit.py --strict-export
   python3 scripts/validate_detection_packs.py --json
   python3 scripts/eval_precision_recall.py --baseline tests/fixtures/eval_baseline_manifest.json
   ```
   *(`test_disposable_pg.py` already runs all `tests/test_*.py` unit and PostgreSQL modules in parallel — do not run `unittest discover` beforehand. `dev` PR CI skips `--coverage`, `measure_processing.py`, and multi-arch Docker builds so feature merges stay fast, and skips duplicate post-merge `push` CI on `dev`.)*
3. **Independent read-only review:** Run the read-only `code-review` audit against the **exact candidate commit SHA** before merging into `dev` (focused on the PR diff) and as a final cross-PR batch audit on `dev -> main` before merging or releasing.
4. **Tier 2 — Batch promotion `dev -> main` (`~4.5m` CI):**
   - Fold the CalVer version bump, `CHANGELOG.md`, and `docs/releases/vYYYY.M.N.md` onto `dev` before opening `dev -> main` (no separate `chore/release` PR required).
   - `dev -> main` runs full `--coverage`, `measure_processing.py`, unified precision/recall manifest verification, multi-arch `docker-build` (`amd64` + `arm64`, splitting `verify_fresh_install.py` umasks `022`/`077` in parallel across architectures), `verify-bootstrap.sh`, Trivy zero-CVE scans, and full 3-language CodeQL.
   - Merge via a **regular merge commit** after explicit human approval.
5. **Tier 3 — Tag & Weekly Maintenance:**
   - **CalVer releases (`vYYYY.M.N` or `vYYYY.M.N.P`):** Tag on `main`. `.github/workflows/release.yml` checks if verified `:sha-<SHA>` multi-arch digests already exist on GHCR and promotes them directly to `:YYYY.M.N`, `:latest`, and Docker Hub in ~30s without rebuilding (falling back to a full build only if `:sha-<SHA>` is absent; see [`docs/public-release-checklist.md`](public-release-checklist.md)).
   - **Between releases (`:edge` / `:sha-<40hex>`):** Merges to `main` publish `:edge` and `:sha-<40hex>` without advancing `:latest`.
   - **Weekly schedule (Monday 06:00 UTC):** Full uncached multi-arch rebuild, Trivy CVE rescan, full CodeQL, and full PG + coverage verification.

## Mandatory Release Sequence (Attested Operator Deployments)

Managed via `scripts/test_disposable_pg.py` and `scripts/dokimasia-release-train.py` (`pull|pull-extractor|build|build-extractor|release|proof`):

1. **Verify candidate image before touching `main`:** Keep `main` on the deployed predecessor while pulling/building and verifying the candidate image (never build from a dirty tree).
2. **Swap source and deploy together:** Under `watch.lock`, fast-forward `main` (`git merge --ff-only <candidate>`) and deploy immediately.
3. **Verify or roll back together:** `scripts/dokimasia-deploy.py verify` must exit `0` (`{"failures": []}`) and `dokimasia.integrity check` must report `ok`; on failure, roll back **both** `main` and containers together.
4. **Keep docs-only commits outside attested release candidates:** Documentation updates change Git commit hashes without changing runtime manifests — land docs-only commits on `main` outside active attested rollouts.

*Why `main` trails until cutover:* Health probes compare the mounted checkout against the manifest baked into running containers; advancing `main` early triggers intentional drift alerts.
