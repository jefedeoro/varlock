# Varlock Security Audit

**Date:** 2026-03-10
**Scope:** Full codebase review of [varlock](https://github.com/dmno-dev/varlock) (env variable management + secret handling CLI)
**Version reviewed:** 0.4.0 (pre-release)

---

## Executive Summary

Varlock is an environment variable management tool with schema validation, secret redaction, leak scanning, and plugin-based secret manager integrations (1Password, AWS, Azure, GCP, Infisical, Bitwarden, Pass).

**Overall assessment:** The project has a solid architecture and good design intentions (AI-safe config, leak scanning, runtime redaction). However, several **critical command injection vulnerabilities** and **unsafe plugin loading patterns** exist that would need to be resolved before production use with untrusted inputs or in multi-user environments.

The tool is primarily a **developer CLI** that runs locally with the user's own permissions, which significantly reduces the real-world exploitability of many findings. However, the plugin system introduces a remote code execution surface that warrants serious attention.

---

## Critical Findings

### 1. Command Injection via `execSync` (CRITICAL)

**File:** `packages/varlock/src/lib/exec-sync-varlock.ts:32,52`

```typescript
const result = execSync(`varlock ${command}`, { ... });
// and
const result = execSync(`${possibleVarlockPath} ${command}`, { ... });
```

The `command` parameter is concatenated directly into a shell string. If any upstream caller passes unsanitized input, shell metacharacters (`;`, `|`, `$()`, backticks) would allow arbitrary command execution.

**Mitigating factor:** The callers appear to pass hardcoded command strings (e.g., `"load --format json"`), not user-controlled input. However, this is a fragile contract — any future caller passing user input would create an RCE.

**Recommendation:** Use `execFileSync('varlock', command.split(' '), ...)` or pass arguments as an array to avoid shell interpretation entirely.

---

### 2. Command Injection in Package Manager Installation (CRITICAL)

**File:** `packages/varlock/src/cli/helpers/js-package-manager-utils.ts:163-171`

```typescript
execSync([
  opts.packagePath && `cd ${opts.packagePath} &&`,
  `${opts.packageManager} add ${opts.packageName}`,
  ...
].filter(Boolean).join(' '));
```

Both `packagePath` and `packageName` are injected into a shell command without escaping. A malicious or unexpected package name containing shell metacharacters would allow code execution.

**Mitigating factor:** Called from the `init` wizard where `packageName` is typically `"varlock"` and `packagePath` comes from local detection. Not directly user-controlled from CLI args.

**Recommendation:** Use `execFileSync` with argument arrays, or at minimum shell-escape all interpolated values.

---

### 3. Command Injection via `tar` in Plugin Downloads (CRITICAL)

**File:** `packages/varlock/src/env-graph/lib/plugins.ts:384`

```typescript
await exec(`tar -xzf ${tmpTgz} -C ${tmpExtractDir}`);
```

File paths are interpolated into a shell command. While these paths are generated internally with random hex suffixes, the pattern is inherently unsafe and susceptible to future path-based injection if the naming scheme changes.

**Additional risk:** tar extraction doesn't use `--no-same-owner` or validate against path traversal via symlinks in the archive. A malicious `.tgz` plugin could write files outside the intended directory.

**Recommendation:** Use a tar library (e.g., `tar` npm package) instead of shelling out, or use `execFile('tar', ['-xzf', tmpTgz, '-C', tmpExtractDir])` with argument arrays.

---

### 4. Unsafe Plugin Code Execution via `vm.runInContext` with `globalThis` (CRITICAL)

**File:** `packages/varlock/src/env-graph/lib/plugins.ts:108-127`

```typescript
const context = vm.createContext(globalThis, {
  codeGeneration: { strings: true, wasm: true },
});
// ...
const script = new vm.Script(wrapped, { filename: filePath });
const result = script.runInContext(context);
```

The VM context is created from `globalThis`, giving the plugin **full access** to the Node.js runtime — `process`, `require`, filesystem, network, etc. Node's `vm` module is explicitly [not a security mechanism](https://nodejs.org/api/vm.html#vm_vm_executing_javascript) — it provides no sandboxing.

Combined with the plugin download system (finding #3), a malicious plugin downloaded over HTTPS could execute arbitrary code with full access to the user's system.

**Mitigating factor:** This code path only runs in SEA (compiled binary) builds as a workaround for ESM import limitations. In normal Node.js execution, plugins are loaded via standard `import()`.

**Recommendation:** This is architecturally expected for a plugin system, but should be clearly documented. Consider adding plugin signature verification or a plugin allowlist.

---

## High-Severity Findings

### 5. Plugin Download Without Integrity Verification (HIGH)

**File:** `packages/varlock/src/env-graph/lib/plugins.ts:343-414`

The `downloadPlugin()` function:
- Downloads a `.tgz` from a URL specified in `@plugin()` decorators in `.env` files
- No checksum/hash verification of downloaded content
- No signature verification
- No allowlist of trusted plugin sources
- Cache directory (`~/.varlock/plugins-cache`) created without explicit restrictive permissions
- Cache index (`index.json`) could be tampered with to redirect plugin loads

**Attack scenario:** A compromised CDN or MITM attack (though HTTPS mitigates this) could serve a malicious plugin tarball that gets extracted and executed.

**Recommendation:** Add integrity hashes (e.g., `@plugin("https://...", { integrity: "sha256-..." })`), restrict plugin sources, or add a signature verification step.

---

### 6. Path Traversal in `@import` Decorator (HIGH)

**File:** `packages/varlock/src/env-graph/lib/data-source.ts:312-318`

```typescript
if (importPath.startsWith('~/') || importPath === '~') {
  fullImportPath = path.join(os.homedir(), importPath.slice(1));
} else if (importPath.startsWith('/')) {
  fullImportPath = importPath;
}
```

Absolute paths and home-directory-relative paths are accepted without boundary validation. An `@import("/etc/shadow")` or `@import("~/../../../etc/passwd")` in a malicious `.env.schema` file could read arbitrary files.

**Mitigating factor:** The `.env.schema` file is a local project file that the developer controls. An attacker would need write access to the project's schema file, at which point they likely already have broader access.

**Recommendation:** Consider restricting imports to within the project directory, or at minimum warn when importing from outside the project root.

---

### 7. Insecure File Permissions on User Config (HIGH)

**File:** `packages/varlock/src/cli/helpers/telemetry.ts:141-152`

```typescript
mkdirSync(userVarlockDirPath, { recursive: true });
writeFileSync(userVarlockConfigFilePath, JSON.stringify({...}), { flag: 'w' });
```

The `~/.varlock/config.json` file is created without explicit permission mode. Default umask on many systems would make it world-readable (`0o644`). The codebase has TODO comments about storing login credentials here in the future.

**Recommendation:** Set `mode: 0o600` on the config file and `mode: 0o700` on the directory.

---

## Medium-Severity Findings

### 8. TOCTOU Race Condition in Plugin Cache (MEDIUM)

**File:** `packages/varlock/src/env-graph/lib/plugins.ts:358-361`

Between checking if a cached plugin directory exists and using it, the directory could be modified or replaced by another process (symlink swap attack on multi-user systems).

### 9. TOCTOU in Git Hook Installation (MEDIUM)

**File:** `packages/varlock/src/cli/commands/scan.command.ts:329-354`

Between checking if a pre-commit hook exists and writing/appending to it, the file could be modified. Also `chmod` is called after `writeFile`, leaving a brief window with default permissions.

### 10. Regex Denial of Service (ReDoS) Potential in Redaction (MEDIUM)

**File:** `packages/varlock/src/runtime/env.ts:43-57`

The redaction regex is built dynamically from secret values. If a secret contains regex-special characters that aren't properly escaped, or if there are many secrets with overlapping patterns, the regex could exhibit catastrophic backtracking. The code does escape special chars (line 49), which is good, but the overall pattern structure with alternation and surrounding optional matches could still be problematic with adversarial inputs.

### 11. Error Messages May Leak Sensitive Information (MEDIUM)

**File:** `packages/varlock/src/lib/exec-sync-varlock.ts:71-75`

```typescript
if (errAny.stdout) console.log(errAny.stdout.toString());
if (errAny.stderr) console.error(errAny.stderr.toString());
```

Failed command stderr/stdout is printed directly, which could contain environment variables, paths, or partial secret values.

---

## Low-Severity Findings

### 12. `__VARLOCK_ENV` Contains All Secrets in process.env (LOW)

**File:** `packages/varlock/src/runtime/env.ts:222-223`

```typescript
serializedEnvData = JSON.parse(process.env.__VARLOCK_ENV);
```

The entire serialized env graph (including all secret values) is passed via `process.env.__VARLOCK_ENV` when using `varlock run`. This means all secrets are visible in `/proc/[pid]/environ` on Linux and via `ps e` on some systems.

**Mitigating factor:** This is a common pattern (dotenv, direnv, etc. all do this). The alternative (file descriptor passing, shared memory) adds significant complexity.

### 13. Temporary Files Without `O_EXCL` (LOW)

**File:** `packages/varlock/src/env-graph/lib/plugins.ts:367,382`

Temp files use `crypto.randomBytes(8)` for uniqueness but don't use exclusive creation flags. Race conditions are theoretically possible but require high-privilege local access.

### 14. No HTTPS Redirect Validation in Plugin Downloads (LOW)

**File:** `packages/varlock/src/env-graph/lib/plugins.ts:370`

`https.get()` follows redirects by default in some configurations, potentially allowing HTTPS-to-HTTP downgrade. The current Node.js `https` module doesn't follow redirects automatically, but this should be explicitly verified if HTTP client libraries are swapped.

---

## Positive Security Properties

The codebase has several commendable security features:

1. **Leak scanning (`varlock scan`)**: Proactively scans codebase for plaintext secrets — a genuinely useful security feature
2. **Runtime log redaction**: `patch-console.ts` and `patch-response.ts` intercept output to redact secrets — defense in depth
3. **Sensitive value classification**: Schema-level `@sensitive` annotations ensure the tool knows which values need protection
4. **Git hook integration**: Pre-commit scanning catches leaks before they reach version control
5. **AI-safe design**: Schema files expose structure but not values, preventing AI agent secret leakage
6. **Proper regex escaping in redaction**: Special characters in secrets are escaped before regex construction (env.ts:49)
7. **Git command injection avoided in scan**: The scan command uses `spawnAsync('git', [...args])` with argument arrays — the correct approach

---

## Dependency Analysis

The dependency footprint is reasonable for a tool of this scope:

- **Core deps** are well-known packages: `semver`, `ansis`, `exit-hook`
- **No known vulnerable packages** detected in a surface-level review
- The `ky` HTTP client is used in some integrations — a maintained, reputable library
- Plugin integrations pull in official SDKs (AWS, Azure, GCP, 1Password)
- The `peggy` parser generator is well-established

**Concern:** The 1Password plugin bundles WASM SDK files. These should be verified against upstream releases.

---

## Build vs. Buy Recommendation

### Use Varlock If:
- You need a lightweight, dev-focused env management tool with schema validation
- Your threat model is primarily about preventing accidental secret leakage (logs, AI agents, git commits)
- You trust the plugin sources you configure
- You're running it in a single-user development environment
- You're willing to contribute fixes for the command injection issues (or wait for upstream fixes)

### Build Your Own If:
- You need **server-side secret injection** in production (consider HashiCorp Vault, AWS Secrets Manager directly, or Infisical server-side)
- Your threat model includes **malicious local actors** or multi-tenant environments
- You need **audit logging** and **access control** for secret access
- You need **encryption at rest** for local secret storage (varlock doesn't encrypt `.env` files)
- You need **secret rotation** automation
- You require **FIPS-compliant** cryptographic operations

### Key Gap Analysis

| Feature | Varlock | Typical Enterprise Secret Manager |
|---------|---------|----------------------------------|
| Schema validation | Yes | Rarely |
| Leak scanning | Yes | Sometimes (separate tools) |
| Runtime redaction | Yes | No (not applicable) |
| Encryption at rest | No | Yes |
| Access control / RBAC | No | Yes |
| Audit logging | No | Yes |
| Secret rotation | No | Yes |
| Plugin signature verification | No | Yes |
| Multi-tenant isolation | No | Yes |

**Bottom line:** Varlock is a **developer experience tool**, not a **security infrastructure tool**. It excels at preventing accidental leaks during development but shouldn't be compared to Vault/Infisical/AWS Secrets Manager as a secrets backend. The two are complementary — in fact, varlock has plugins for those backends.

For the command injection issues: they're real but low-exploitability given the tool's local-only, developer-controlled context. They should still be fixed as good hygiene, and the maintainers appear active.
