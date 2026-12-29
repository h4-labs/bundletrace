"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");

const { platformInfo, download, sha256File, verifyChecksum, resolveExtractedBinary, ensureBinary } = require("./cli.js");

test("platformInfo matches current host runtime", () => {
  const info = platformInfo();
  assert.ok(info.triple.length > 0);
  assert.ok(["tar.gz", "zip"].includes(info.archive));
});

test("verifyChecksum accepts exact SHA-256 and rejects mismatch or missing entry", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-npm-test-"));
  try {
    const f = path.join(dir, "bundletrace-v0.5.0-x86_64-unknown-linux-gnu.tar.gz");
    fs.writeFileSync(f, "synthetic-archive-bytes");
    const digest = sha256File(f);
    const asset = path.basename(f);
    const okSums = `${digest}  ${asset}\n`;
    assert.equal(verifyChecksum(okSums, asset, f), digest);

    assert.throws(() => verifyChecksum(`${"0".repeat(64)}  ${asset}\n`, asset, f), /Checksum mismatch/);
    assert.throws(() => verifyChecksum(`${digest}  other-file.tar.gz\n`, asset, f), /Missing checksum entry/);
    assert.throws(() => verifyChecksum(`${digest}  evil-${asset}\n`, asset, f), /Missing checksum entry/);
    assert.equal(verifyChecksum(`${digest} *${asset}\n`, asset, f), digest);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("platformInfo rejects darwin-x64 upfront with source install guidance", () => {
  assert.throws(() => platformInfo("darwin", "x64"), /brew install h4-labs\/tap\/bundletrace/);
  assert.equal(platformInfo("darwin", "arm64").triple, "aarch64-apple-darwin");
});

test("download refuses non-HTTPS URLs", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-npm-dl-"));
  try {
    const dest = path.join(dir, "out.tar.gz");
    await assert.rejects(
      () => download("http://example.com/archive.tar.gz", dest),
      /Refusing non-HTTPS download URL/
    );
    assert.equal(fs.existsSync(dest), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("resolveExtractedBinary promotes legacy nested Windows archive path and fails if missing", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-npm-nested-"));
  try {
    const triple = "x86_64-pc-windows-msvc";
    const nestedDir = path.join(dir, "target", triple, "release");
    fs.mkdirSync(nestedDir, { recursive: true });
    fs.writeFileSync(path.join(nestedDir, "bundletrace.exe"), "fake-pe");
    const promoted = resolveExtractedBinary(dir, triple, ".exe");
    assert.equal(promoted, path.join(dir, "bundletrace.exe"));
    assert.equal(fs.readFileSync(promoted, "utf8"), "fake-pe");
    assert.equal(fs.existsSync(path.join(dir, "target")), false);

    const emptyDir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-npm-empty-"));
    try {
      assert.throws(() => resolveExtractedBinary(emptyDir, triple, ".exe"), /did not contain bundletrace\.exe/);
    } finally {
      fs.rmSync(emptyDir, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("ensureBinary honors BUNDLETRACE_BIN override without network", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-npm-bin-"));
  const prev = process.env.BUNDLETRACE_BIN;
  try {
    const fake = path.join(dir, "bundletrace-fake");
    fs.writeFileSync(fake, "stub");
    process.env.BUNDLETRACE_BIN = fake;
    assert.equal(await ensureBinary(), fake);
  } finally {
    if (prev === undefined) delete process.env.BUNDLETRACE_BIN;
    else process.env.BUNDLETRACE_BIN = prev;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI launcher forwards arguments and exit code via BUNDLETRACE_BIN", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-npm-exec-"));
  try {
    const cli = path.join(__dirname, "cli.js");
    const res = spawnSync(process.execPath, [cli, "-e", "console.log(process.argv.slice(1).join(','))", "alpha", "beta"], {
      env: { ...process.env, BUNDLETRACE_BIN: process.execPath },
      encoding: "utf8",
    });
    assert.equal(res.status, 0);
    assert.equal(res.stdout.trim(), "alpha,beta");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
