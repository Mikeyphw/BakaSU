# BakaSU Manager — Roadmap v1.0

Date: 2026-11-28 | Status: PLANNED | Target repository: Mikeyphw/BakaSU (1476075728)

## Objective and boundaries

Maintain a clean manager-focused distribution of official BakaSU, automatically integrating upstream changes, building manager APKs, publishing signed stable/beta releases, and providing fail-closed in-app updates. Preserve upstream kernel and userspace source, module features and authorship. Do not import the old fork's module reinstall, historical ZIP discovery, module installation security customizations, custom kernel modifications, recovery sessions, F01–F10 qualification machinery or historical delivery infrastructure. Existing upstream functionality must not be removed. Retain manager APK security checks; these are distinct from excluded module ZIP changes.

Reference upstream: Baka-SU/BakaSU, main at `99ff0a27ca5477180da6d70e7387b91b0a9aa5b7` observed 2026-11-28. Re-resolve on bootstrap. Migration reference: Mikeyphw/BakaSU-Legacy main `163952fb17c0d956e196ec2b324d5881a8f5efc6`. Open F05-ATOMIC PR head is not the migration baseline. Destination owner/name and application identity must be bound before implementation. Keep existing fork intact; no repository deletion or metadata migration.

## Active milestones

| ID | Milestone | Depends on | Implementation | Acceptance |
|---|---|---|---|---|
| M00 | Fresh-fork bootstrap | — | IMPLEMENTED | PENDING |
| M01 | Clean upstream baseline and identity | M00 | PARTIAL | PENDING |
| M02 | Automatic upstream synchronization | M01 | PLANNED | PENDING |
| M03 | Hosted manager builds and testing | M02 | PLANNED | PENDING |
| M04 | Persistent signing and automated release publication | M03, signer authorization | PLANNED | PENDING |
| M05 | Secure in-app stable and beta updates | M01, M04 manifest contract | PLANNED | PENDING |
| M06 | Kernel compatibility and guarded installation | M05, actual kernel evidence | PLANNED | PENDING |
| M07 | Integrated qualification and operational acceptance | M01–M06 | PLANNED | PENDING |

All eight milestones are counted. Source complete 1/8; accepted 0/8; delivered 0/8 in the new repository. These are new-project counts, not a judgment on previous fork implementations. M04–M06 interfaces may be developed together; the actual first production publication requires M07 pre-release gates.

## M00 — Fresh-fork bootstrap

- M00-P01: Verify new repository ID, original upstream parent, preserved legacy repository, exact source and tree, and separate native state.
- M00-P02: Bind the baseline config, guard against wrong repository/source and refuse production signing, publication or device changes.

Acceptance: owner-authorized repository provisioning, exact identity proof and native foundation delivery; hosted verification remains pending.

## M01 — Clean upstream baseline and identity

- M01-P01: Create a true fork under an available owner (or explicitly approve a standalone mirror if the fork slot is unavailable). Verify parent, repository ID, default branch and exact initial Git ancestry. No changes to old repo.
- M01-P02: Bind destination owner/name, source baseline, app ID, supported ABIs, licensing and existing signer fingerprint. Determine whether old fork package `com.mikeyphw.bakasu` can be retained safely. No assumption of compatibility with official APKs.
- M01-P03: Establish minimal config, tracked roadmap, regression inventory, branch/workflow permissions and manager-only hosted CI. Prevent inherited optional bot/translation credentials from becoming unnecessary operational prerequisites; leave upstream source intact where not in scope.
- M01-P04: Prove kernel/userspace trees and excluded module behavior equal the corresponding upstream baseline; verify migration changes are only approved manager/build/workflow files and narrow supporting tests/docs.

Acceptance: exact fork/commit/tree identities, upstream ancestry and licenses, scope inventory, clean baseline, owner-approved identity and permission boundary.

## M02 — Automatic upstream synchronization

- M02-P01: Poll upstream on a 15-minute target cadence plus manual dispatch. Scheduled Actions are not real-time and may be delayed; enable explicitly in the new fork.
- M02-P02: Stable candidates derive from published non-draft stable releases and resolved tags; beta candidates derive from successful official manager builds on upstream main, bound to exact upstream SHA and workflow/run identity. Do not treat an unsigned workflow artifact as a release.
- M02-P03: Integrate exact upstream commit into a candidate branch with ordinary Git ancestry; preserve custom manager patches. No force push. Detect conflicts, changed tags, missing evidence, source drift and excluded-scope changes; stop with actionable diagnostics. Never change upstream itself.
- M02-P04: Serialize sync/promotion; deduplicate source/event/channel identities using a small durable source-bound record (e.g. protected branch/release metadata), not ephemeral cache. Resume after interruptions and reconcile uncertain writes before retry. Use bounded retries and manual retry route. No migration of old journals.
- M02-P05: Run required tests before promotion; only authorized bot/App with minimal permissions can advance reviewed-policy branches. Account for GitHub token-trigger limitations; use explicit workflow orchestration or narrowly scoped App where needed. No bypass of required checks or branch protections.

Acceptance: repeat event, overlapping runs, conflict, stale HEAD, moved tag, API failure, lost response, retry and successful promotion all tested; live scheduled run observed separately.

## M03 — Hosted manager builds and testing

- M03-P01: Pin integrated source commit/tree, upstream event, toolchain and dependency inputs. Build manager-only Android APKs for upstream-supported architectures; preserve upstream packaging and required userspace assets. No local Gradle.
- M03-P02: Run Kotlin/source policy tests, formatting, Android lint and compile/build checks, relevant negative cases and upstream-required dependencies. Use verified caches and bounded transient retries; no test suppression.
- M03-P03: Capture exact source/build identities, output filenames, ABI, size, SHA-256, package, version and provenance. Separate diagnostics from production artifacts; failed or stale builds never publish.
- M03-P04: Verify build-derived candidate UAPI and minimum KernelSU requirements against actual corresponding source/build interfaces. Missing trustworthy requirements block the candidate; never infer them from the currently installed manager.

Acceptance: successful hosted build on exact candidate plus regression/failure tests, artifact identity and compatibility derivation independently checked.

## M04 — Persistent signing and automated release publication

- M04-P01: Retain original signer only after independently verifying certificate, private key access and encrypted offline backup. Protect signing environment and never expose secret values. Preserve app ID/signature continuity where supported. Rotation is explicit and separately reviewed.
- M04-P02: Confirm supported kernel manager authorization before claiming a usable root manager. Official upstream kernel allowlists specific certificate sizes/digests; a custom APK signature alone is insufficient. Verify authorized existing signer or supported existing kernel build configuration without changing kernel source. If unavailable, block production release for that target; no trust bypass or custom kernel patch.
- M04-P03: Allocate version codes monotonically across channels, above actual installed/published floor and within Android limits; never reuse a code for different bytes. Stable/beta ordering must support switching when a newer eligible version exists, without downgrade.
- M04-P04: Sign exact qualified APKs using persistent key. Verify APK v2 signature, single expected signer, package, version, ABI and final byte digest; clean private transient material on success/failure. Never sign untrusted PR input.
- M04-P05: Generate versioned manifest from final signed build: channel, release tag, source identities, filename, versionCode, ABI, APK SHA-256 and size, signer certificate SHA-256, manager UAPI and minimum KernelSU version. Authenticate manifest through signed metadata or equivalent reviewed cryptographic binding; verify exact release asset membership.
- M04-P06: Publish via serialized draft → upload → independent readback → publish transaction; stable is a release and beta a prerelease. Bind tag to exact source. Reconcile retries without duplicate release or asset mutation; reject conflicts, partial upload and tampering. Automatic publication only after all applicable production gates are approved and pass; failed candidates remain unpublished.

Acceptance: real protected hosted signing and release test, exact manifest/signature/asset readback, interruption and duplicate tests, version-floor tests, verified kernel authorization for supported target. Initial owner approval of signer and publication policy is required; routine green builds need no manual promotion unless a configured protection requires it.

## M05 — Secure in-app stable and beta updates

- M05-P01: Change update discovery to destination repository only. Stable reads eligible published stable releases; beta reads eligible published prereleases. No upstream nightly ZIP fallback, draft release or debug artifact installation.
- M05-P02: Select newer candidate matching device ABI and installed app identity. Maintain existing preferences and UI semantics where possible; support changelog and clear loading/no update/error states. No automatic downgrade or silent install.
- M05-P03: Strictly parse manifest and verify source/release/asset binding, size, SHA-256, signer and compatibility metadata; reject ambiguity, duplicates, invalid fields and cross-repository redirect. Reject missing evidence rather than guess.
- M05-P04: Download into private temporary storage with cancellation/error handling and bounded network access. Verify final file bytes, actual Android package/version, signer continuity and native ABI roster; never install a partial file. Preserve normal user-controlled Android package installer path.

Acceptance: positive and adversarial tests for both channels, wrong repository, wrong package/signer/ABI/version, missing manifest, malformed metadata, corruption, network failure and no eligible release.

## M06 — Kernel compatibility and guarded installation

- M06-P01: Candidate-specific manager UAPI and minimum KernelSU version must match actual live kernel evidence; use upstream-supported runtime interfaces, manager authorization and root availability. Check ABI independently. Distinguish COMPATIBLE, INCOMPATIBLE and UNKNOWN with actionable explanations.
- M06-P02: Missing/unknown or incompatible data blocks update installation on both channels. Recheck runtime before download and before user-confirmed installer handoff; block stale runtime or candidate selection. Reverify private APK identity immediately before handoff.
- M06-P03: Keep guard internal/nonexported and route all manager-update install entry points through it; no root trust bypass, forced update, silent downgrade or modification of module ZIP flows.
- M06-P04: Validate supported signer/kernel combination with actual device evidence. Preserve normal update and failure recovery UX; ensure a recovery/rollback plan is available before device acceptance.

Acceptance: runtime positive and negative matrix, signer authorization, wrong UAPI, insufficient kernel version, no root, unknown status, wrong ABI, changed runtime and real-device update test. No compatibility claim beyond actually verified conditions.

## M07 — Integrated qualification and operational acceptance

- M07-P01: Execute focused source/regression tests and independently check exact final tree and artifact identities; verify kernel/userspace parity with integrated upstream and no excluded custom feature migration.
- M07-P02: Qualify first beta and stable release on hosted CI with protected signer, actual release readback and end-to-end manifest/APK checks; observe scheduled upstream sync and successful subsequent event. Test failed pipeline does not publish.
- M07-P03: Independently exercise installed manager update on supported authorized kernel/device with owner consent, both channels, upgrade continuity and negative compatibility cases. Device acceptance separate from hosted build/release evidence.
- M07-P04: Document minimal operator runbook: sync status, failed build, retry/resume, signer backup, release rollback/withdrawal (no automatic downgrade), conflict recovery and emergency publication stop. Preserve relevant receipts for this new project only.
- M07-P05: Audit every promise against exact source, tests, live CI and device/release evidence; retain separate implementation, local operator, native delivery, hosted CI, device and release statuses. Record applicable permissions independently; no promotion of pending evidence to PASS.

Acceptance: all 34 promises evidenced (M00 2, M01 4, M02 5, M03 4, M04 6, M05 4, M06 4, M07 5). No final production readiness claim until all required gates pass.

## Delivery and sequencing

Approved cohesive batches: M00–M01 bootstrap; M02–M03 synchronization and build; M04–M06 end-to-end signed update chain; M07 integrated acceptance. Reconcile current authoritative governance and exact source before each native delivery; use fresh pinned Showcase foundation applicable at implementation time. Keep one cumulative qualified operator for this new roadmap once implementation begins; do not reuse historical runnable payloads. No source-only/WIP operator delivery. Hosted CI and device/release gates remain independent of local operator qualification. No local Gradle, no remote mutations from the chat connector. Repository setup, credential provisioning, branch protection changes, production signing/publishing and device operations require respective owner authorization and verification.

## Current blockers and decisions

- The old personal account already has a true fork in this network. The destination owner/name is unresolved; create under another eligible owner or explicitly choose a standalone mirror. Do not delete/recreate the existing fork.
- Signer authorization and package continuity are unverified on actual target kernel. Upstream kernel `kernel/manager/manager_sign.h` and `kernel/manager/apk_sign.c` demonstrate fixed official certificate checks plus conditional custom build configuration. No source patch to circumvent trust is in scope.
- The 15-minute schedule, combined monotonic version counter, automatic routine publication after initial protected-policy approval, and stable/beta event definitions are proposed design choices. Provider scheduling is not guaranteed. No remote action or implementation qualification has occurred.
- Governance pointer v1.70 snapshot/candidate hashes were verified while drafting; this document is a proposed new roadmap, not a qualified native delivery. Complete applicable governance verification is required before implementation.

## M00–M01 delivery boundary

Upstream manager application ID and runtime remain unchanged. The proposed fork ID and persistent signer are not authorized yet; M01-P02 remains partial. The baseline workflow tests source and parity only. Existing upstream manager build and lint gates remain in source; signing, publication and new automatic synchronization/builds are deferred. Do not provision production secrets or enable release publication. The upstream release workflow explicitly refuses the new fork.
