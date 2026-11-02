# Architectural Design Note: Isolated Runner for Untrusted Execution

## 1. Context and Problem Statement
Saha allows executing native Python tasks and scripts within a task-specific workspace. While Saha strictly avoids invoking system shells (`cmd.exe`, `powershell.exe`, `/bin/sh`) and strips sensitive API keys and secrets from child process environments, in-process execution on host operating systems (especially Windows) provides no kernel-level namespace or cgroup isolation:
- On Windows, child processes share the host OS user token and can inspect system resources or access unprotected files outside the workspace unless restricted by container boundaries.
- On POSIX, while resource limits (`RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NPROC`) can cap resource starvation and denial-of-service, they do not prevent host file-system reading or inter-process signaling.

## 2. High-Level Architecture
The isolated runner architecture shifts untrusted code execution from the host process into ephemeral, throwaway OCI containers managed via Docker or containerd.

```
+-------------------------------------------------------------+
|                     Saha Host Server                        |
|                                                             |
|  +------------------+         +--------------------------+  |
|  | Task Executor    | ------> | Isolated Runner Client   |  |
|  +------------------+         +--------------------------+  |
+---------------------------------------------|---------------+
                                              | (Docker API / unix socket)
                                              v
+-------------------------------------------------------------+
|             Ephemeral Sandbox Container (OCI)               |
|                                                             |
|  - Network: --network none (air-gapped)                     |
|  - Filesystem: --read-only rootfs                           |
|  - Mounts:                                                  |
|      * /app (read-only base runtime)                        |
|      * /workspace (tmpfs or bind mount of task workspace)   |
|  - User: Non-root UID 10001 (unprivileged)                  |
|  - Security Options:                                        |
|      * --cap-drop ALL                                       |
|      * --security-opt no-new-privileges:true                |
|  - Resource Limits:                                         |
|      * --cpus="1.0"                                         |
|      * --memory="512m"                                      |
|      * --pids-limit=64                                      |
+-------------------------------------------------------------+
```

## 3. Security Properties & Guarantees

### 3.1 Network Air-Gapping (`--network none`)
All child execution containers are provisioned with `--network none`. The container network namespace contains only a loopback interface (`lo`) with no external routing. Any egress attempt, metadata service probing (`169.254.169.254`), or DNS resolution attempt fails immediately at the kernel packet filter level.

### 3.2 Read-Only Root Filesystem (`--read-only`)
The base Linux root filesystem is mounted strictly read-only. Scripts cannot modify system binaries, install software, or write to `/bin`, `/usr`, `/etc`, or `/lib`.

### 3.3 Strict Workspace Confining & tmpfs
The only writable locations are:
1. `/workspace`: Bind-mounted from the owner task's isolated directory (`/data/workspace/<task_id>`).
2. `/tmp`: A temporary, non-executable `tmpfs` volume with a maximum size limit (e.g. `tmpfs:size=64M,noexec,nosuid,nodev`).

### 3.4 Capability Dropping & Privilege Escalation Prevention
- All Linux capabilities are dropped (`--cap-drop ALL`), preventing raw socket creation, ptrace inspection, or device configuration.
- `no-new-privileges:true` prevents `setuid` binaries from elevating privileges.
- Execution runs under an unprivileged user (UID `10001`, GID `10001`).

### 3.5 Resource Limits (DoS Prevention)
Kernel cgroups enforce hard ceilings:
- CPU quota: `1.0` core.
- Memory: `512 MB` maximum; out-of-memory terminates the container cleanly.
- Process limit: `pids-limit=64` to prevent fork bombs.
- Wall-clock timeout: The runner enforces a maximum execution timeout (default: 15s) after which `docker kill` is issued.

## 4. Lifecycle of an Execution Job
1. **Preparation**: The host executor stages the task script and input files inside the task's workspace directory.
2. **Container Launch**: The runner spins up `saha-runner:ephemeral` with:
   ```bash
   docker run --rm \
     --network none \
     --read-only \
     --cap-drop ALL \
     --security-opt no-new-privileges:true \
     --user 10001:10001 \
     --cpus 1.0 \
     --memory 512m \
     --pids-limit 64 \
     --tmpfs /tmp:rw,noexec,nosuid,size=64m \
     -v "/data/workspace/<task_id>:/workspace:rw" \
     -w /workspace \
     saha-runner:ephemeral \
     python -I script.py
   ```
3. **Capture & Cleanup**:
   - Standard output and standard error are captured with a 64 KB truncation cap.
   - The container terminates and is automatically destroyed (`--rm`).
   - The return code is recorded in the task ledger.

## 5. Host Platform Implications
- **Linux Hosts**: Native Docker/containerd provides immediate, low-latency container instantiation (< 200ms per run using pre-warmed pools).
- **Windows / macOS Hosts**: Requires Docker Desktop or a lightweight Linux VM (WSL2 / Lima). In environments where Docker is unavailable, the fallback local runner executes with scrubbed environments and POSIX resource limits, explicitly documenting that full kernel isolation is deferred to containerized deployments.
