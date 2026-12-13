Vendored upstream clash-verge-service-ipc v2.7.6, cached commit b2a7427, GPL-3.0.
Guard-channel feature, compiled channel identity and IPC path are added.
Legacy old-Clash service cleanup is disabled for Guard installers/uninstallers.
The production manifest omits unavailable test-only dependencies; the original
test-capable manifest is preserved as Cargo.with-upstream-tests.toml.
Owner tokens/session proofs, runtime staging, core trust/hash attestation, lifecycle,
installation/uninstallation implementation retain their upstream checks.
On macOS, Guard uses its own core-execution lock, shared by its service and
sidecar; upstream production/development keep their existing shared lock.
Sidecar residual-process checks exclude only exact upstream registered helper/core
paths, retaining refusal for Guard and unknown residual processes.
Build app client AND standalone service/installers with guard-channel. Do not mix
upstream prebuilt service binaries with this client. No service is installed here.
