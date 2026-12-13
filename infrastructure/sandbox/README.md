# AppClone sandbox isolation

Reference implementation: `packages/appclone` (`DockerSandboxRunner`, `ProcessSandboxRunner`, `ConcurrencyLimitedRunner`, `runVerification`).

## What the hardened container gives (used today)

`docker run` is invoked through `child_process.spawn` with an argument array (never a shell string):

| Control | Flag |
|---|---|
| No network (default) or an `--internal` network only | `--network none` |
| Read-only root filesystem, small non-executable scratch | `--read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m` |
| No Linux capabilities, no privilege escalation | `--cap-drop ALL --security-opt no-new-privileges` |
| Non-root user (root is refused) | `--user 1000:1000` |
| CPU / memory / process limits | `--cpus 1 --memory 512m --memory-swap 512m --pids-limit 256` |
| Ephemeral, never pulled implicitly | `--rm --pull never`, unique `appclone-<random>` name |
| Wall-clock limit | timer → `docker rm --force <name>` |
| Read-only inputs | `--mount type=bind,...,readonly` (the bundled harness only) |
| Synthetic environment only | `findProductionCredentials(env)` refuses `DATABASE_URL`, `AWS_*`, vendor API keys/tokens, connection strings, private keys and real `immune_*` tokens before anything starts |

Inside the sandbox the harness starts the application, a loopback stand-in for the control plane's five agent-facing routes (so the **real** `@immune/node` agent verifies and enforces a bundle signed with an ephemeral key whose private half never enters the sandbox), replays the `ReplayEnvelope`s and prints one result line.

## What it does not give

A container shares the host kernel. A kernel or runtime escape, a side channel, or a Docker daemon misconfiguration breaks the boundary. **A plain Docker container is not an adequate boundary for arbitrary hostile workloads** (customer code under active exploitation, unknown binaries, exploit payloads with native code). The hardened container is acceptable only for controlled scenarios: first-party or customer-provided images replayed with synthetic data and declarative HTTP steps. Every `VerificationJob` produced with it says so in `limitations`.

`ProcessSandboxRunner` is weaker still (scrubbed env + timeout, no network/filesystem isolation). It exists so the workflow can run on a machine without Docker and labels every result `LOW ISOLATION`.

## MicroVM path (design, not built)

`SandboxRunner` is the seam: `run(spec) → Result<SandboxRun, SandboxError>`. A `MicroVmSandboxRunner` implements the same interface:

1. **Image → rootfs**: export the OCI image to an ext4 rootfs (read-only), plus a per-run writable overlay discarded afterwards. Cache rootfs by image digest; record digest, app version and deployment id in the evidence.
2. **Boot**: Firecracker (or Cloud Hypervisor) under the `jailer` — dedicated uid/gid, chroot, cgroup v2 limits, seccomp filter on the VMM, no host devices beyond virtio-blk and a vsock. Kata Containers is the drop-in alternative when a Kubernetes runtime class is preferred; gVisor is a middle tier (user-space kernel, no hardware virtualization).
3. **Network**: no tap device by default. When a scenario needs simulated dependencies, a tap attached to an isolated bridge with egress dropped at the host and the simulators as the only peers.
4. **Control channel**: the harness plan goes in and the result line comes out over vsock; nothing is mounted from the host.
5. **Lifecycle**: one VM per phase, hard wall-clock kill of the VMM process, snapshot-restore of a warm VM per (image digest, build) to keep verification latency low; the concurrency cap stays in `ConcurrencyLimitedRunner`.
6. **Host**: dedicated verification hosts with KVM, no production credentials or network routes present on them, separate cloud account/project from the control plane.

Selection rule to implement with it: policy validation of first-party fixtures → hardened container; anything replaying attacker-influenced payloads against customer images → microVM only, and the job fails closed (`inconclusive`, never a pass) when the required tier is unavailable.
