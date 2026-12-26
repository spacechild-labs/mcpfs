# mcpfs for SpaceChild: plan

Status: slice 1 built and tested (branch `spacechild/slice-1`). Date: 2026-12-05.

## Goal

Any agent can use our tools as files and shell commands, whatever AI runs it (Grok, Muse, Dot, Claude or a local
model). It works inside a sealed sandbox where the host decides which MCP servers appear. The agent never holds a
credential. Every call is checked first:

- Is the agent live in KAX?
- Has the agent said yes to this action?

## What upstream mcpfs is today

This is from reading `48b359f`, the first public release.

- **Catalog.** `vfs/` connects to each server once, discovers tools, resources and skills, and freezes them into an
  inode tree (`tree.rs`). To see new names, you remount.
- **Sessions.** `session.rs` parses the mount arguments.
  - There is one rmcp client per server, over Streamable HTTP (`http.rs`, which bounds response sizes) or stdio.
  - Startup is all-or-nothing: if one server fails, the others are cancelled.
- **Credentials.** `MCPFS_BEARER_TOKEN`, or `--bearer-token-env VAR` per named server.
  - The token is read once, at mount time.
  - The README says: "have the server's auth client acquire or refresh the token and remount".
  - Tokens are removed from stdio children's environments.
- **Tool calls.**
  1. A tool is a Bash script. The `mcpfs` helper encodes the arguments.
  2. It sends them through three ioctls on the open script (APPEND, RUN, NEXT; `ioctl/`).
  3. `Vfs::invoke` runs `mcp::call` with a 5 s request timeout.
  4. The server's resource cache is cleared after every call.
  - There was no point where a host could say no.
- **virtio-fs.**
  - `virtiofs/` serves one VMM connection on a vhost-user socket. It has a high-priority queue and one request queue.
  - It enforces per-connection limits: 1,024 open files and 64 MiB of snapshots.
  - Each daemon serves one connection; a new VM connection needs a new daemon.
  - The guest needs the `mcpfs` helper binary and Bash.
  - **Tokens stay on the host.** The guest only sees inodes. This is the property SpaceChild most needs.

## (A) Generic features worth proposing upstream

These features know nothing about SpaceChild, and each one stands alone.

| # | Feature | Status |
|---|---|---|
| A1 | **Per-call policy hook.** The `Policy` trait (`vfs/src/policy.rs`) is asked before every tool call. A denial returns a tool error and **never sends the request**. `--policy-command PROGRAM` on both adapters: the call goes to the program as JSON on stdin; exit 0 allows it, anything else denies, and the first stdout line is the reason. Fail-closed on spawn error, timeout (5 s) or bad exit. Bearer-token variables are removed from the program's environment. | **built** |
| A2 | **Credential helper.** `--bearer-token-command PROGRAM` per HTTP server, named or unnamed. The program prints a token, or `{"token":…,"expires_in":N}`. It runs on first use and is cached until expiry (10 s margin; 300 s for a bare token). On a 401 the token is dropped, the helper runs again and the request is retried **once** (a 401 means the server did not act). No remount. Errors never echo the token. | **built** |
| A3 | **Audit log.** `--audit-log PATH`: one JSON line per tool call, with time, server, tool, policy decision, result status, duration and the SHA-256 of the arguments (not the arguments, unless `--audit-arguments`). Hooks into the same spot as A1. | next |
| A4 | **Per-server scoping at discovery.** `--tools-allow GLOB` / `--tools-deny GLOB` / `--read-only-tools`, which uses the `readOnlyHint` annotation. Tools that are filtered out **do not appear** in the tree, so the host decides what a guest can even see. A1 still checks every call. | next |
| A5 | **Configurable request timeout.** `REQUEST_TIMEOUT` is fixed at 5 s, which is short for real servers (city tools, consent lookups). | small |
| A6 | **Policy hook for resource reads.** The same trait with an `event: "resources/read"` document, for servers whose resources are sensitive. | later |
| A7 | **Catalog refresh on `notifications/tools/list_changed`** without a remount. This is larger: the frozen inode tree must allow new nodes. | later |

A1 and A2 are on the branch `upstream/policy-hook-and-credential-helper`, rebased on upstream `main`, with no
SpaceChild code. The draft PR text is at the end of this file. Per the instructions, nothing is opened against
openai/mcpfs. The owner decides.

## (B) SpaceChild-specific pieces (kept in this fork, crate `spacechild/`)

| # | Piece | Status |
|---|---|---|
| B1 | **KAX entitlement policy.** `mcpfs-spacechild-policy` (binary) and `SpaceChildPolicy` (library, which implements `Policy` for in-process use). Before every call it sends `POST KAX_ENTITLEMENT_URL {agentId}` with the `KAX_ENTITLEMENT_TOKEN` bearer (Agent-Kax #952). Only `live: true` with basis `obc-free` or `paid`, for **this** agent ID, passes. A 503 (KAX's answer while its token is unset), any HTTP error, a timeout (3 s), a malformed reply or a different agent ID all deny. Bearer tokens are sent only over HTTPS, or plain HTTP to localhost. Tokens come from files (`*_TOKEN_FILE`), never argv. | **built** |
| B2 | **Consent check.** After KAX says live, the policy sends `POST SPACECHILD_CONSENT_URL {agentId, ownerId, server, tool}`, names only and never arguments. Only `{"answer":"yes"}` allows. No consent URL, a 404, `"no"`, `"other"`, a missing record or an error all deny: **no answer = no**. The SpaceChild side is not built yet (see below). | client **built**; server side pending |
| B3 | **SpaceChild SSO credential helper** `mcpfs-spacechild-token` (an A2 program). It runs on the host and is started per agent mount. It obtains the agent's per-server token from SpaceChild (for KAX MCP: the agent's KAX identity token). Before handing out a person-scoped token it checks it with `POST auth.spacechild.love/auth/sso/verify`. It never holds the SSO signing secret. It prints `{"token","expires_in"}`. | next |
| B4 | **Per-agent mounts.** One `mcpfs-virtiofs` daemon per agent VM, started by a host supervisor, with: the server set the host chose for that agent (A4 filters); that agent's helper (B3); and that agent's policy (B1+B2, `SPACECHILD_AGENT_ID` fixed per daemon). Nothing in the guest can change which agent it is. | next |
| B5 | **Entitlement cache in-process.** KAX sends `maxAgeSec` (60) and `Cache-Control: private, max-age=60`. When `SpaceChildPolicy` is embedded in a daemon rather than run as a command, cache a `live` answer for at most `maxAgeSec`. Never cache a denial longer than one call. | small |

### What SpaceChild needs to add (for `spacechilddesign`; proposed contract, not built here)

ADR-0001 §4 defines `agent_consents` with `{principal, action, scope, …, answer: yes|no|other, expires_at,
revoked_at}` and a fail-closed gate. The mcpfs policy needs:

- **A new action `use_tool`.** Its scope is `<server>/<tool>` (for example `kax/city_look`), or `<server>/*` if the
  agent says yes to a whole server. The question text names the server, the tool and what it does (from the tool's
  description).
- **A lookup endpoint** `POST /api/consents/check` (the name is a suggestion), behind a service bearer that only the
  mcpfs host holds:
  - request: `{agentId, ownerId, server, tool}`
  - reply: `{"answer": "yes"}` only when an unrevoked, unexpired `yes` matches. Any other case returns `{"answer": "no"}`.
- The gate logic already planned in ADR-0001 phase 1 does this. The endpoint only exposes it to the host.

### Which credential each of our servers needs

| Server | Endpoint | Credential | Notes |
|---|---|---|---|
| KAX City MCP | `https://kax.ninja-portal.com/api/mcp` | the agent's KAX identity token (`Authorization: Bearer`) | `tools/list` is open. Every `tools/call` needs an identity, read-only ones included. With none, the call returns an `isError` result, so nothing acts. Each tool carries a `readOnlyHint` (good for A4). |
| Command Center NATS MCP | Lovable-hosted (`kannaka-labs/nats`) | operator sign-in today | Some tools spend or act (`place_bet`, `wake_machine`, `buy_credits`). For agents: A4 allow-list of read-only tools, plus B2. Needs a per-agent credential story before any agent gets it. |

## Where the sandbox runs (QEMU vs Firecracker)

Firecracker has no virtio-fs device, so the debain2 `~/sandbox-vm` guest cannot mount mcpfs.

**(i) Plain Linux guest on QEMU on debain2 with `mcpfs-virtiofs`. Low effort, about 1 to 2 days.**

What debain2 already has:

- `qemu-system-x86_64`, `/dev/kvm` (the user is in the `kvm` group), 196 GB RAM, and 20 cores.
- Upstream ships working QEMU examples (`examples/qemu*.sh`).

What it needs:

- **Shared memory for vhost-user:** `-object memory-backend-memfd,id=mem,size=2G,share=on -machine memory-backend=mem`.
- **A guest kernel with `CONFIG_VIRTIO_FS`.** The Ubuntu kernels in our sandbox images have it.
- **In the guest:** Bash, the `mcpfs` helper at a fixed path, and `mount -t virtiofs -o ro mcpfs /mnt/mcp`.
- **No guest network** (`NET` unset, as in ADR-0001 §5).
  - The only way out is the virtio-fs share, and the host decides what it holds.
  - Work for this: a `workshop-vm` QEMU launcher next to the Firecracker one, a per-agent daemon supervisor (B4), and
    a smoke test.
  - cloud-hypervisor also supports vhost-user-fs and boots like Firecracker. It is a fallback if QEMU's surface is
    too large.
- **Do not reuse `~/sandbox-vm`.** Its timer claims TrustBridge runs (ADR-0001 §2.4).

**(ii) QuantumOS guest mounting virtio-fs. Large effort: about 4 to 6 person-weeks of kernel work, plus weeks for
userland.**

From `kannaka-labs/QuantumOS` at `135782f`. Nothing was changed.

- **What already exists.**
  - QOS has a virtio core with modern virtio-pci and virtio-mmio transports (`kernel/src/virtio_pci.c`,
    `virtio_mmio.c`, ADR-0024).
  - Its drivers are net, blk, rng and vsock. There is **no virtio-fs, FUSE or 9p**, and no issue or ADR plans one.
- **What is missing.**
  - There is no mountable VFS. Files come from a ustar initrd plus a RAM overlay. Paths are capped at 128 bytes.
  - There are no ioctl, stat or xattr syscalls. mcpfs tools need ioctl.
  - `SPAWN` runs ELF only: no shebang, and no Bash.
- **Estimate.**

  | Work | Time |
  |---|---|
  | virtio-fs device | 3 to 5 days |
  | FUSE client subset (INIT, LOOKUP, GETATTR, READDIR, OPEN/READ/RELEASE, GETXATTR, IOCTL) | 7 to 10 days |
  | Mount layer and syscalls | 7 to 12 days |
  | CI with a memfd-backed QEMU | 2 to 3 days |
  | Bash, or a POSIX shell port, plus libc work | weeks |

- **Cheaper QOS route.** A small native QOS client that speaks MCP over the vsock QOS already has, to a host-side
  mcpfs-style proxy that applies the same A1 policy. No FUSE needed.
- Recommendation: start SpaceChild on (i), and treat QOS as a later, separate track.

## Slice 1 (this branch): what was built and tested

Tests were run on debain2 (Linux, `nice`, `-j 6`) with `cargo test --workspace`. All pass, three runs in a row.
`cargo clippy --workspace --all-targets -- -D warnings` is clean, and `cargo fmt --check` is clean.

New tests:

- **`vfs::policy`** (5):
  - exit 0 allows, and the program sees the exact call document;
  - a nonzero exit denies with a sanitized first line;
  - a silent denial names the exit status;
  - a missing program and a timeout both deny;
  - bearer-token variables are hidden from the program.
- **`vfs` (2):**
  - `policy_runs_before_every_tool_call_and_denied_calls_never_leave`: against the stdio fixture, a denied tool is
    never seen by the server (checked with the fixture's call log), and an allowed one returns its result;
  - parsing of `--policy-command`.
- **`vfs::credential` (2) + `mcp` (1):**
  - parsing helper output, and errors that never echo the token;
  - `credential_helper_token_is_refreshed_after_rotation`. The HTTP fixture now needs a token from a file (new
    `--require-token-file` option). The test:
    1. connects through the helper;
    2. rotates the token on the server;
    3. calls again;
    4. sees one 401, one helper rerun and a successful call, in the same session, with no remount.
- **`session` (1):** `--bearer-token-command` per server. It is rejected for stdio and together with
  `--bearer-token-env`.
- **`spacechild/tests/policy.rs` (6), against a mock KAX and consent server:**
  - live (`obc-free` or `paid`) plus a yes is allowed, and the exact bearer and body are checked;
  - six not-live or malformed entitlement replies deny without asking for consent;
  - 503, 401, non-object replies and a closed port deny;
  - no answer is no: an unset consent source, `"no"`, `"YES"`, `true`, `{}` and a 404 all deny;
  - HTTPS is required off-host;
  - the policy binary speaks the A1 protocol end to end.

### Spike: KAX City MCP over FUSE (2026-12-05, debain1)

- **Setup.** `mcpfs-fusefs` (release build from this branch) ran in a throwaway `--rm` container on debain1. The
  container had `/dev/fuse` and `CAP_SYS_ADMIN`; nothing was installed on the host.
- **Mount.** `https://kax.ninja-portal.com/api/mcp` with **no token**, plus a policy that allows only `city_rooms` and
  `joinery_catalog`.
- **Results.**
  - `ls tools/` listed all 38 city tools. `city_rooms --help` printed the tool's description from the catalog.
  - `city_rooms '{}'` went through the whole invocation path to KAX and back. KAX answered with `isError` ("send your
    KAX agent identity token"). KAX needs an identity for every `tools/call`, read-only ones included, so no data comes
    back without a token. Nothing acted in the city.
  - `city_enter '{}'` was **denied by the policy and never sent**:
    `{"error":{"message":"denied by policy: spike policy: only read-only listing tools are allowed"}}`.
  - The mount was unmounted and the files removed.
- **Next.** To get data back, mount per agent with that agent's identity token from B3.

## Upstream PR candidates (prepared, not opened)

1. **"Add a per-call policy hook (`--policy-command`)"**: A1. Branch `upstream/policy-hook-and-credential-helper`
   (commit 1).
2. **"Refresh bearer tokens through a credential helper (`--bearer-token-command`)"**: A2. Same branch (commit 2). It
   can be split into its own PR.
3. Later: audit log (A3), tool scoping at discovery (A4), configurable timeout (A5).

Draft description for 1 and 2 (one PR or two):

> mcpfs can only use a bearer token read at mount time, and it has no way for the host to refuse a tool call. Both
> matter when the mount is handed to a less-trusted process or guest, which is the reason the virtio-fs backend
> exists.
>
> **Policy hook.** `Vfs::connect_with_policy` takes an optional `Arc<dyn Policy>`. `Vfs::invoke` asks it before every
> `tools/call`. A denial is returned as a tool error, and no request is sent, so the cache stays valid. Both adapters
> accept `--policy-command PROGRAM`:
>
> - The program reads `{"version":1,"event":"tools/call","server":…,"tool":…,"arguments":…}` on stdin.
> - Exit 0 allows the call. Anything else denies it, and the first stdout line becomes the reason.
> - Spawn failures and a 5 s timeout deny.
> - The mount's bearer-token variables are removed from the program's environment.
>
> **Credential helper.** `--bearer-token-command PROGRAM` per HTTP server, named or unnamed:
>
> - The program prints a token, or `{"token":…,"expires_in":N}`.
> - The token is cached until shortly before expiry.
> - On HTTP 401 it is dropped and the request is retried once with a fresh token. A 401 means the server rejected the
>   request before acting, so the retry cannot repeat a side effect.
> - This replaces "remount after replacing the token" for long-lived mounts.
>
> Tests: unit tests for both protocols, a VFS test showing a denied call never reaches the fixture server, and an
> HTTP test that rotates the fixture's required token mid-session. `cargo test`, `clippy -D warnings` and `fmt` are
> clean.

## Open questions

- **Consent endpoint.** Its name and service bearer must be agreed with `spacechilddesign` (SpaceChild PRs; this fork
  does not edit SpaceChild).
- **The Command Center NATS MCP.** It needs a per-agent credential before it can be mounted for agents. Today it is
  operator-only.
- **Tool arguments.** They are never sent to KAX or the consent service. If a future scope needs them (for example
  "only this room"), the consent record would carry a scope pattern and the policy would match it locally.
