// `bun run package` host half: pin verification, tar format, and a full host build (with stand-in binaries) whose
// bundled API serves /healthz from the extracted release.
import { spawn, spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { HEX64, bunFromNpmTarball, litestreamFrom, loadPins, migrationSql, migrationsMarker, packageHost, rustApiFrom, type HostPins } from "../package/host.ts";
import { createTarGz, readTar } from "../package/tar.ts";
import { sha256Hex, sha512B64 } from "../package/util.ts";

const repoRoot = resolve(import.meta.dirname, "../..");
const tmp = mkdtempSync(join(tmpdir(), "pkg-host-test-"));
// The directory holds a packed and an extracted copy of the repository's content, which grows every day. Removing
// it took more than the default 10 s hook limit on a loaded CI runner on 2026-12-14 and failed the whole file after
// every test in it had passed (issue 17679). Same limit as a test (vitest.config.ts).
afterAll(() => rmSync(tmp, { recursive: true, force: true }), 120_000);

const fakeBun = Buffer.from("#!/bin/sh\necho fake bun\n");
const fakeBunTgz = createTarGz([{ name: "package/bin/bun", data: fakeBun, mode: 0o755 }, { name: "package/package.json", data: Buffer.from("{}") }]);
const fakeLs = Buffer.concat([Buffer.from([0x7f]), Buffer.from("ELF fake litestream")]);
const fakeLsTgz = createTarGz([{ name: "litestream", data: fakeLs, mode: 0o755 }]);

function pins(over: Partial<{ bun: Partial<HostPins["bun"]>; litestream: Partial<HostPins["litestream"]> }> = {}): HostPins {
  return {
    bun: { version: "1.4.5", tarball: "https://example.invalid/bun.tgz", integrity: `sha512-${sha512B64(fakeBunTgz)}`, binary_path: "package/bin/bun", binary_sha256: sha256Hex(fakeBun), ...over.bun },
    litestream: { version: "0.3.13", asset: "litestream.tar.gz", url: "https://example.invalid/ls.tgz", sha256: sha256Hex(fakeLsTgz), binary_name: "litestream", ...over.litestream },
  };
}

async function freePort(): Promise<number> {
  return new Promise((ok) => {
    const s = createServer();
    s.listen(0, "127.0.0.1", () => {
      const p = (s.address() as { port: number }).port;
      s.close(() => ok(p));
    });
  });
}

describe("tar", () => {
  it("round-trips long names, modes and symlinks deterministically", () => {
    const long = `${"d".repeat(80)}/${"e".repeat(60)}/file.txt`;
    const a = createTarGz([{ name: long, data: Buffer.from("x") }, { name: "bin/", mode: 0o755 }, { name: "bin/run", data: Buffer.from("r"), mode: 0o755 }, { name: "cur", linkname: "bin" }]);
    const b = createTarGz([{ name: "cur", linkname: "bin" }, { name: "bin/run", data: Buffer.from("r"), mode: 0o755 }, { name: "bin/", mode: 0o755 }, { name: long, data: Buffer.from("x") }]);
    expect(a.equals(b)).toBe(true);
    const files = readTar(a);
    expect(files.find((f) => f.name === long)?.data.toString()).toBe("x");
    expect(files.find((f) => f.name === "bin/run")?.mode).toBe(0o755);
    expect(files.find((f) => f.name === "cur")).toMatchObject({ type: "2", linkname: "bin" });
    const dir = join(tmp, "tar-rt");
    mkdirSync(dir);
    const t = spawnSync("tar", ["-xzf", "-", "-C", dir], { input: a });
    expect(t.status, String(t.stderr)).toBe(0);
    expect(readFileSync(join(dir, long), "utf8")).toBe("x");
  });
});

describe("pins", () => {
  it("checked-in pins are well formed; Litestream is a real digest", () => {
    const p = loadPins(join(repoRoot, "infra", "host", "pins.json"));
    expect(p.bun.version).toBe("1.4.5");
    expect(p.bun.tarball).toBe("https://registry.npmjs.org/@oven/bun-linux-aarch64/-/bun-linux-aarch64-1.4.5.tgz");
    expect(p.bun.integrity).toMatch(/^sha512-[A-Za-z0-9+/]{86}==$/);
    expect(p.bun.binary_sha256).toMatch(HEX64);
    expect(p.litestream.sha256).toMatch(HEX64);
  });
  it("accepts a matching bun npm tarball and refuses a tampered one", () => {
    expect(bunFromNpmTarball(fakeBunTgz, pins().bun).equals(fakeBun)).toBe(true);
    const evil = createTarGz([{ name: "package/bin/bun", data: Buffer.from("evil") }]);
    expect(() => bunFromNpmTarball(evil, pins().bun)).toThrow(/REFUSING.*integrity/);
    expect(() => bunFromNpmTarball(fakeBunTgz, pins({ bun: { binary_sha256: "0".repeat(64) } }).bun)).toThrow(/REFUSING.*binary/);
  });
  it("refuses Litestream when the pin is UNVERIFIED or does not match", () => {
    expect(() => litestreamFrom(fakeLsTgz, pins({ litestream: { sha256: "UNVERIFIED" } }).litestream)).toThrow(/REFUSING.*UNVERIFIED/);
    expect(() => litestreamFrom(fakeLsTgz, pins({ litestream: { sha256: "a".repeat(64) } }).litestream)).toThrow(/REFUSING.*mismatch/);
    expect(litestreamFrom(fakeLsTgz, pins().litestream).equals(fakeLs)).toBe(true);
    expect(litestreamFrom(fakeLs, pins({ litestream: { sha256: sha256Hex(fakeLs) } }).litestream).equals(fakeLs)).toBe(true);
  });
});

/** The first bytes of an ELF64 LE executable/PIE file for a machine (183 = aarch64, 62 = x86-64). */
const elf = (machine: number, rest = "", opts?: { eiClass?: number; eiData?: number; eType?: number }) => {
  const b = Buffer.alloc(20);
  b.write("\x7fELF", "latin1");
  b[4] = opts?.eiClass ?? 2; // ELFCLASS64
  b[5] = opts?.eiData ?? 1; // ELFDATA2LSB
  b.writeUInt16LE(opts?.eType ?? 3, 16); // ET_DYN (PIE)
  b.writeUInt16LE(machine, 18);
  return Buffer.concat([b, Buffer.from(rest)]);
};

describe("the Rust API (ADR 5099)", () => {
  const src = (...p: string[]) => readFileSync(join(repoRoot, ...p), "utf8");

  it("takes only an executable ELF binary matching bin/bun", () => {
    expect(rustApiFrom(elf(183, "rust"), elf(183)).equals(elf(183, "rust"))).toBe(true);
    expect(rustApiFrom(elf(183, "rust", { eType: 2 }), elf(183)).equals(elf(183, "rust", { eType: 2 }))).toBe(true);
    expect(() => rustApiFrom(elf(62), elf(183))).toThrow(/REFUSING.*another machine/);
    expect(() => rustApiFrom(elf(183, "", { eiClass: 1 }), elf(183))).toThrow(/REFUSING.*another machine/);
    expect(() => rustApiFrom(elf(183, "", { eiData: 2 }), elf(183))).toThrow(/REFUSING.*another machine/);
    expect(() => rustApiFrom(elf(183, "", { eType: 1 }), elf(183))).toThrow(/REFUSING.*not an executable ELF/);
    expect(() => rustApiFrom(Buffer.from("#!/bin/sh\n"), elf(183))).toThrow(/REFUSING.*not an ELF/);
  });

  it("reads every migration of both servers, and they are the same", () => {
    const ts = migrationSql(src("api", "src", "db.ts"), "ts");
    // Each migration but the first begins with a comment `// vN`.
    expect(ts.length).toBe(Math.max(...[...src("api", "src", "db.ts").matchAll(/^ {2}\/\/ v(\d+):/gm)].map((m) => Number(m[1]))));
    expect(migrationSql(src("rust-api", "src", "migrations.rs"), "rust")).toEqual(ts);
  });

  it("is in the release only when asked for", async () => {
    const repo = join(tmp, "rust-repo");
    for (const rel of ["api", "checker", "infra/host", "rust-api/src/migrations.rs", "package.json", "tsconfig.base.json", "config"]) cpSync(join(repoRoot, rel), join(repo, rel), { recursive: true });
    const env = { PATH: process.env.PATH ?? "", HOME: tmp, GIT_CONFIG_GLOBAL: "/dev/null" };
    for (const args of [["init", "-q"], ["add", "."], ["-c", "user.name=test", "-c", "user.email=test@example.org", "commit", "-qm", "fixture"]]) expect(spawnSync("git", args, { cwd: repo, env }).status).toBe(0);
    symlinkSync(join(repoRoot, "node_modules"), join(repo, "node_modules"));
    const bunTgz = join(tmp, "elf-bun.tgz"), litestream = join(tmp, "rust-ls.tgz"), rustApi = join(tmp, "shrincs-api"), tgz = createTarGz([{ name: "package/bin/bun", data: elf(183, "bun") }]);
    writeFileSync(bunTgz, tgz);
    writeFileSync(litestream, fakeLsTgz);
    const rustMigrations = migrationSql(src("rust-api", "src", "migrations.rs"), "rust");
    const rust = elf(183, `${rustMigrations.join("\n")}\n${migrationsMarker(rustMigrations)}\n`);
    writeFileSync(rustApi, rust);
    const o = { repoRoot: repo, version: "t1", pins: pins({ bun: { integrity: `sha512-${sha512B64(tgz)}`, binary_sha256: sha256Hex(elf(183, "bun")) } }), bunTgz, litestream, log: () => {} };
    const files = (dir: string) => new Map(readTar(readFileSync(join(dir, "api-host-t1.tar.gz"))).map((f) => [f.name.replace("api-host-t1/", ""), f]));

    const without = await packageHost({ ...o, outDir: join(tmp, "no-rust") }), plain = files(join(tmp, "no-rust"));
    expect([...plain.keys()].filter((n) => /rust|shrincs-api$/.test(n))).toEqual([]);
    expect(JSON.stringify(without) + plain.get("release.json")!.data.toString()).not.toContain("rust");

    const m = await packageHost({ ...o, outDir: join(tmp, "rust"), rustApi }), both = files(join(tmp, "rust"));
    const sha = sha256Hex(rust);
    expect(m.rust_api_sha256).toBe(sha);
    expect(JSON.parse(both.get("release.json")!.data.toString())).toMatchObject({ rust_api_sha256: sha });
    expect(both.get("SHA256SUMS")!.data.toString()).toContain(`${sha}  bin/shrincs-api\n`);
    for (const f of ["bin/shrincs-api", "host/rust/start.sh", "host/rust/shrincs-server.sh"]) expect(both.get(f)?.mode, f).toBe(0o755);
    // Nothing else differs.
    const changed = [...both.keys()].filter((n) => !plain.get(n)?.data.equals(both.get(n)!.data));
    expect(changed.sort()).toEqual(["SHA256SUMS", "bin/shrincs-api", "host/rust/", "host/rust/shrincs-server.sh", "host/rust/start.sh", "release.json"]);

    // A binary built with an extra newer migration (has all 1..N SQL strings, but wrong migrations digest).
    const withExtra = elf(183, `${rustMigrations.join("\n")}\n${migrationsMarker([...rustMigrations, "CREATE TABLE extra (x INT);"])}\n`);
    writeFileSync(rustApi, withExtra);
    await expect(packageHost({ ...o, outDir: join(tmp, "refused-extra"), rustApi })).rejects.toThrow(/REFUSING.*migrations digest/);

    // A binary built before the last migration.
    writeFileSync(rustApi, elf(183, rustMigrations.slice(0, -1).join("\n")));
    await expect(packageHost({ ...o, outDir: join(tmp, "refused"), rustApi })).rejects.toThrow(/REFUSING.*lacks database migration/);
    const migrations = join(repo, "rust-api/src/migrations.rs");
    writeFileSync(migrations, readFileSync(migrations, "utf8").replace("CREATE TABLE meta", "CREATE TABLE meta2"));
    await expect(packageHost({ ...o, outDir: join(tmp, "refused"), rustApi })).rejects.toThrow(/REFUSING.*migrations/);
  });

  it("start.sh names the real services, and --check tells a server that starts from one that does not", () => {
    const dir = join(tmp, "start"), start = join(dir, "host/rust/start.sh"), bin = join(dir, "bin/shrincs-api");
    mkdirSync(join(dir, "bin"), { recursive: true });
    cpSync(join(repoRoot, "infra/host/rust"), join(dir, "host/rust"), { recursive: true });
    const run = (script: string, args: string[], env: Record<string, string>) => {
      writeFileSync(bin, `#!/bin/sh\n${script}\n`, { mode: 0o755 });
      return spawnSync(start, args, { encoding: "utf8", env: { PATH: process.env.PATH ?? "", ...env } });
    };
    const region = { AWS_REGION: "us-east-1", CONTENT_ROOT: "/c", FIXED_NOW: "x" };
    expect(Object.fromEntries(run("env", [], region).stdout.trim().split("\n").map((l) => l.split(/=(.*)/s).slice(0, 2)))).toMatchObject({
      ALLOW_REAL_CLIENTS: "1", GITHUB_WEB_BASE: "https://github.com", GITHUB_API_BASE: "https://api.github.com", GITHUB_DOWNLOAD_BASE: "https://codeload.github.com",
      LAMBDA_BASE: "https://lambda.us-east-1.amazonaws.com", AWS_METADATA_BASE: "http://169.254.169.254", CONTENT_ROOT: "/c",
    });
    expect(run("env", [], region).stdout).not.toContain("FIXED_NOW");
    expect(run("env", [], {}).status).not.toBe(0);
    // The same words as rust-api/src/api_config.rs and main.rs.
    expect(src("rust-api", "src", "main.rs")).toContain('"task api failed to start: {e}"');
    expect(src("rust-api", "src", "api_config.rs")).toContain('format!("missing required environment variable {name}")');
    expect(run('echo "task api failed to start: missing required environment variable ${CONTENT_ROOT-CONTENT_ROOT}" >&2; exit 1', ["--check"], region).status).toBe(0);
    expect(run("echo no such library; exit 127", ["--check"], region).status).toBe(1);
  });

  it("the switch never touches what install.sh and the units do", () => {
    expect(spawnSync("bash", ["-n", join(repoRoot, "infra/host/rust/shrincs-server.sh")]).status).toBe(0);
    expect(src("infra", "host", "install.sh")).not.toContain("rust");
    expect(src("infra", "host", "systemd", "shrincs-api.service")).not.toMatch(/rust/i);
    // Elsewhere than on its own release the drop-in runs the same command as the unit.
    const stock = /^ExecStart=(.*)$/m.exec(src("infra", "host", "systemd", "shrincs-api.service"))![1]!;
    const scriptSrc = src("infra", "host", "rust", "shrincs-server.sh");
    expect(scriptSrc.replaceAll("$PREFIX", "/opt/shrincs")).toContain(`fi; exec ${stock}'`);
    expect(scriptSrc).toContain("# sha256: $sha");

    // Verify the drop-in's ExecStart pins both release (-ef) and binary SHA-256: replacing bytes under the same version falls back to TypeScript.
    const root = join(tmp, "dropin-pin");
    const ver = "2026-12-16-abc";
    const rel = join(root, "releases", ver);
    mkdirSync(join(rel, "bin"), { recursive: true });
    mkdirSync(join(rel, "host", "rust"), { recursive: true });
    mkdirSync(join(rel, "app"), { recursive: true });
    writeFileSync(join(rel, "bin", "shrincs-api"), "trialled-rust-v1", { mode: 0o755 });
    writeFileSync(join(rel, "host", "rust", "start.sh"), "#!/bin/sh\necho started-rust\n", { mode: 0o755 });
    writeFileSync(join(rel, "bin", "bun"), "#!/bin/sh\necho started-typescript\n", { mode: 0o755 });
    writeFileSync(join(rel, "app", "server.js"), "");
    symlinkSync(`releases/${ver}`, join(root, "current"));
    const sha = sha256Hex(Buffer.from("trialled-rust-v1"));
    const execLine = /^ExecStart=\/bin\/sh -c '(.*)'$/m.exec(scriptSrc)![1]!
      .replaceAll("$PREFIX", root)
      .replaceAll("$version", ver)
      .replaceAll("$sha", sha);
    expect(spawnSync("/bin/sh", ["-c", execLine], { encoding: "utf8" }).stdout.trim()).toBe("started-rust");
    // Repackage under the same version name with different binary bytes: must fall back to TypeScript.
    writeFileSync(join(rel, "bin", "shrincs-api"), "repackaged-rust-v2", { mode: 0o755 });
    expect(spawnSync("/bin/sh", ["-c", execLine], { encoding: "utf8" }).stdout.trim()).toBe("started-typescript");
  });
});

describe("host release", () => {
  it("install.sh passes bash -n", () => {
    const r = spawnSync("bash", ["-n", join(repoRoot, "infra", "host", "install.sh")], { encoding: "utf8" });
    expect(r.status, r.stderr).toBe(0);
  });

  it("builds a verifiable tarball whose bundled API serves /healthz", async ({ task }) => {
    // Build against a compact git checkout seeded with tests/fixtures/content rather than packing, extracting and
    // importing all 50k+ live repository records in a unit test.
    const fixtureRepo = join(tmp, "fixture-repo");
    mkdirSync(fixtureRepo, { recursive: true });
    for (const rel of ["AGENTS.md", "package.json", "tsconfig.base.json", "api", "checker", "config", "policy", "protocol"]) {
      cpSync(join(repoRoot, rel), join(fixtureRepo, rel), { recursive: true });
    }
    mkdirSync(join(fixtureRepo, "infra"), { recursive: true });
    cpSync(join(repoRoot, "infra", "host"), join(fixtureRepo, "infra", "host"), { recursive: true });
    const fixtureContent = join(repoRoot, "tests", "fixtures", "content");
    for (const rel of ["baseline", "governance", "tasks", "findings", "reviews", "decisions", "leads", "graveyard", "graph", "people", "notices"]) {
      if (existsSync(join(fixtureContent, rel))) {
        cpSync(join(fixtureContent, rel), join(fixtureRepo, rel), { recursive: true });
      }
    }
    const gitEnv = { PATH: process.env.PATH ?? "", HOME: tmp, GIT_CONFIG_GLOBAL: "/dev/null" };
    expect(spawnSync("git", ["init", "-q"], { cwd: fixtureRepo, env: gitEnv }).status).toBe(0);
    expect(spawnSync("git", ["add", "."], { cwd: fixtureRepo, env: gitEnv }).status).toBe(0);
    expect(spawnSync("git", ["-c", "user.name=test", "-c", "user.email=test@example.org", "commit", "-qm", "fixture"], { cwd: fixtureRepo, env: gitEnv }).status).toBe(0);
    symlinkSync(join(repoRoot, "node_modules"), join(fixtureRepo, "node_modules"));

    const bunTgz = join(tmp, "bun.tgz");
    const ls = join(tmp, "ls.tgz");
    await import("node:fs").then((fs) => { fs.writeFileSync(bunTgz, fakeBunTgz); fs.writeFileSync(ls, fakeLsTgz); });
    await expect(packageHost({ repoRoot: fixtureRepo, outDir: join(tmp, "refused"), version: "t1", pins: pins(), bunTgz, log: () => {} })).rejects.toThrow(/REFUSING: no Litestream/);
    const out = join(tmp, "api-host");
    const m = await packageHost({ repoRoot: fixtureRepo, outDir: out, version: "t1", pins: pins(), bunTgz, litestream: ls, log: () => {} });
    expect(m.artifact).toBe("api-host-t1.tar.gz");
    const tgz = readFileSync(join(out, m.artifact));
    expect(sha256Hex(tgz)).toBe(m.sha256);
    expect(readFileSync(join(out, `${m.artifact}.sha256`), "utf8")).toBe(`${m.sha256}  ${m.artifact}\n`);
    const check = spawnSync("sha256sum", ["-c", `${m.artifact}.sha256`], { cwd: out, encoding: "utf8" });
    expect(check.status, check.stderr).toBe(0);

    const ex = join(tmp, "extract");
    mkdirSync(ex);
    expect(spawnSync("tar", ["-xzf", join(out, m.artifact), "-C", ex]).status).toBe(0);
    const rel = join(ex, "api-host-t1");
    for (const p of ["bin/bun", "bin/litestream", "app/server.js", "app/read-worker.js", "app/hostctl.js", "content/config/project.json", "content/policy/rates.yaml",
      "content/protocol/protocol.txt", "host/install.sh", "host/pins.json", "host/litestream.yml.tmpl", "host/systemd/shrincs-api.service", "release.json", "SHA256SUMS"]) {
      expect(existsSync(join(rel, p)), p).toBe(true);
    }
    expect(existsSync(join(rel, "host/src"))).toBe(false);
    // Match install.sh: per-file success lines can exceed spawnSync's output buffer.
    const sums = spawnSync("sha256sum", ["--quiet", "--strict", "-c", "SHA256SUMS"], { cwd: rel, encoding: "utf8" });
    expect(sums.status, sums.error?.message ?? sums.stderr + sums.stdout).toBe(0);
    expect(spawnSync("test", ["-x", join(rel, "host/install.sh")]).status).toBe(0);
    expect(spawnSync("test", ["-x", join(rel, "bin/bun")]).status).toBe(0);
    expect(JSON.parse(readFileSync(join(rel, "release.json"), "utf8"))).toMatchObject({ version: "t1", bun: "1.4.5" });

    // Load the real ExecStartPre bundle. Stop at argument validation, before any secret lookup.
    const hostctl = spawnSync("bun", [join(rel, "app/hostctl.js"), "fetch-secrets", "--out"], {
      cwd: rel, env: { PATH: process.env.PATH ?? "", HOME: tmp }, encoding: "utf8", timeout: 10_000,
    });
    expect(hostctl.status, hostctl.stderr).toBe(1);
    expect(hostctl.stderr).toContain("hostctl: --out needs a path");

    // Run the bundled API from the extracted release with the local Bun (the shipped one is arm64).
    const port = await freePort();
    const data = join(tmp, "data");
    mkdirSync(data);
    const proc = spawn("bun", [join(rel, "app/server.js")], {
      env: { PATH: process.env.PATH ?? "", HOME: tmp, API_PORT: String(port), HOST: "127.0.0.1", CONTENT_ROOT: join(rel, "content"), CONTENT_SYNC: "0", DB_PATH: join(data, "api.sqlite"),
        GITHUB_CLIENT_ID: "x", GITHUB_CLIENT_SECRET: "x", INTERNAL_HMAC_KEY: "k", ADDRESS_HASH_KEY: "a", BOT_REQUEST_KEY: "b" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let logs = "";
    proc.stdout.on("data", (d: Buffer) => { logs += d.toString(); });
    proc.stderr.on("data", (d: Buffer) => { logs += d.toString(); });
    try {
      let res: Response | null = null;
      // The extracted server imports the full repository before binding. Honor a longer
      // Vitest timeout on loaded hosts while keeping the normal 90 s startup budget.
      const deadline = Date.now() + Math.max(90_000, task.timeout - 60_000);
      while (!res && proc.exitCode === null && proc.signalCode === null && Date.now() < deadline) {
        try { res = await fetch(`http://127.0.0.1:${port}/healthz`); } catch { await new Promise((r) => setTimeout(r, 250)); }
      }
      expect(res?.status, `exit=${proc.exitCode ?? proc.signalCode ?? "running"}\n${logs}`).toBe(200);
      expect(await res!.json()).toEqual({ ok: true });
      const nf = await fetch(`http://127.0.0.1:${port}/api/v1/does-not-exist`);
      expect(nf.status).toBe(404);
      expect(await nf.json()).toMatchObject({ error: "invalid-input" });
    } finally {
      proc.kill("SIGTERM");
    }
  });
});
