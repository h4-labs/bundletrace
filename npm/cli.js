#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");

const pkg = require("./package.json");
const VERSION = process.env.BUNDLETRACE_VERSION || `v${pkg.version}`;

function platformInfo(platform = process.platform, arch = process.arch) {
  const key = `${platform}-${arch}`;
  switch (key) {
    case "linux-x64":
      return { triple: "x86_64-unknown-linux-gnu", ext: "", archive: "tar.gz" };
    case "darwin-arm64":
      return { triple: "aarch64-apple-darwin", ext: "", archive: "tar.gz" };
    case "darwin-x64":
      throw new Error("No prebuilt binary is published for darwin-x64; install from source via 'brew install h4-labs/tap/bundletrace' or cargo, or set BUNDLETRACE_BIN.");
    case "win32-x64":
      return { triple: "x86_64-pc-windows-msvc", ext: ".exe", archive: "zip" };
    default:
      throw new Error(`Unsupported platform: ${key}`);
  }
}

function download(rawUrl, dest, redirectsLeft = 5, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return reject(new Error(`Invalid download URL: ${rawUrl}`));
    }
    if (parsed.protocol !== "https:") {
      return reject(new Error(`Refusing non-HTTPS download URL: ${rawUrl}`));
    }
    let settled = false;
    const cleanup = () => {
      try {
        if (fs.existsSync(dest)) fs.unlinkSync(dest);
      } catch {
        // Ignore cleanup failures.
      }
    };
    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };
    const req = https.get(parsed, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        if (redirectsLeft <= 0) {
          return fail(new Error(`Too many redirects fetching ${rawUrl}`));
        }
        let nextUrl;
        try {
          nextUrl = new URL(res.headers.location, parsed).toString();
        } catch {
          return fail(new Error(`Invalid redirect URL from ${rawUrl}`));
        }
        settled = true;
        return download(nextUrl, dest, redirectsLeft - 1, timeoutMs).then(resolve, reject);
      }
      if (res.statusCode !== 200) {
        res.resume();
        const hint = res.statusCode === 404
          ? " (no prebuilt binary for this release/platform; install via 'brew install h4-labs/tap/bundletrace' or cargo)"
          : "";
        return fail(new Error(`HTTP ${res.statusCode} fetching ${rawUrl}${hint}`));
      }
      const out = fs.createWriteStream(dest);
      res.on("error", (err) => {
        out.destroy();
        fail(err);
      });
      res.pipe(out);
      out.on("finish", () => {
        out.close((err) => {
          if (err) return fail(err);
          if (!settled) {
            settled = true;
            resolve();
          }
        });
      });
      out.on("error", fail);
    });
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`Timeout fetching ${rawUrl}`));
    });
    req.on("error", fail);
  });
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function verifyChecksum(sumsText, asset, archivePath) {
  const line = sumsText.split(/\r?\n/).find((l) => {
    const trimmed = l.trim();
    if (!trimmed) return false;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 2) return false;
    return parts[1].replace(/^\*/, "") === asset;
  });
  if (!line) throw new Error(`Missing checksum entry for ${asset}`);
  const expected = line.trim().split(/\s+/)[0].toLowerCase();
  const actual = sha256File(archivePath).toLowerCase();
  if (actual !== expected) {
    throw new Error(`Checksum mismatch for ${asset}: expected ${expected}, got ${actual}`);
  }
  return actual;
}

function resolveExtractedBinary(cacheDir, triple, ext) {
  const binPath = path.join(cacheDir, `bundletrace${ext}`);
  if (fs.existsSync(binPath)) return binPath;
  // Older Windows release zips (<= v0.13.0) preserved target/<triple>/release/bundletrace.exe.
  const nestedPath = path.join(cacheDir, "target", triple, "release", `bundletrace${ext}`);
  if (fs.existsSync(nestedPath)) {
    fs.copyFileSync(nestedPath, binPath);
    fs.rmSync(path.join(cacheDir, "target"), { recursive: true, force: true });
    return binPath;
  }
  throw new Error(`Extracted archive did not contain bundletrace${ext} in ${cacheDir}`);
}

async function ensureBinary() {
  const override = process.env.BUNDLETRACE_BIN;
  if (override && fs.existsSync(override)) return override;

  const { triple, ext, archive } = platformInfo();
  const cacheDir = path.join(os.homedir(), ".cache", "bundletrace", VERSION, triple);
  const binPath = path.join(cacheDir, `bundletrace${ext}`);
  if (fs.existsSync(binPath)) return binPath;

  fs.mkdirSync(cacheDir, { recursive: true });
  const asset = `bundletrace-${VERSION}-${triple}.${archive}`;
  const base = `https://github.com/h4-labs/bundletrace/releases/download/${VERSION}`;
  const archivePath = path.join(cacheDir, asset);
  const sumsPath = path.join(cacheDir, "SHA256SUMS.txt");

  try {
    await download(`${base}/SHA256SUMS.txt`, sumsPath);
    await download(`${base}/${asset}`, archivePath);

    const sumsText = fs.readFileSync(sumsPath, "utf8");
    verifyChecksum(sumsText, asset, archivePath);

    if (archive === "tar.gz") {
      const r = spawnSync("tar", ["-xzf", archivePath, "-C", cacheDir], { stdio: "inherit" });
      if (r.status !== 0) throw new Error("Failed to extract tar.gz release archive");
    } else {
      const escPs = (s) => s.replace(/'/g, "''");
      const r = spawnSync(
        "powershell",
        ["-NoProfile", "-Command", `Expand-Archive -Path '${escPs(archivePath)}' -DestinationPath '${escPs(cacheDir)}' -Force`],
        { stdio: "inherit" }
      );
      if (r.status !== 0) throw new Error("Failed to extract zip release archive");
    }
    const resolved = resolveExtractedBinary(cacheDir, triple, ext);
    if (archive === "tar.gz") {
      fs.chmodSync(resolved, 0o755);
    }
    return resolved;
  } finally {
    if (fs.existsSync(archivePath)) fs.unlinkSync(archivePath);
    if (fs.existsSync(sumsPath)) fs.unlinkSync(sumsPath);
  }
}

if (require.main === module) {
  ensureBinary()
    .then((bin) => {
      const r = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
      process.exit(r.status === null ? 1 : r.status);
    })
    .catch((err) => {
      console.error(`bundletrace launcher error: ${err.message}`);
      process.exit(2);
    });
} else {
  module.exports = { platformInfo, download, sha256File, verifyChecksum, resolveExtractedBinary, ensureBinary };
}
