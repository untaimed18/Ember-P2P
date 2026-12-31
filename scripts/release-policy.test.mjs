import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";

import {
  addLinuxPlatforms,
  collectLinuxBundles,
} from "./add-linux-platforms.mjs";
import {
  collectArtifactPaths,
  hardenManifest,
  parseArtifactPaths,
} from "./harden-update-manifest.mjs";
import {
  actionUses,
  verifyEmberDhtVersion,
  verifyReleasePolicy,
  verifySecurityEpoch,
  verifyVersions,
  verifyWorkflow,
} from "./verify-release-policy.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const packageVersion = JSON.parse(
  readFileSync(join(root, "package.json"), "utf8"),
).version;
const policyFiles = [
  "package.json",
  "package-lock.json",
  "src-tauri/tauri.conf.json",
  "src-tauri/Cargo.toml",
  "src-tauri/Cargo.lock",
  ".github/workflows/release.yml",
  ".github/workflows/emberd-image.yml",
  "src-tauri/src/commands/updater.rs",
  "src-tauri/src/network/ember/dht/mod.rs",
  "docs/index.html",
];

function policyFixture() {
  const fixture = mkdtempSync(join(tmpdir(), "ember-release-policy-"));
  for (const relativePath of policyFiles) {
    const destination = join(fixture, relativePath);
    mkdirSync(dirname(destination), { recursive: true });
    copyFileSync(join(root, relativePath), destination);
  }
  return fixture;
}

/**
 * A policy fixture in a throwaway git repository carrying exactly `tags`.
 *
 * The version-ahead ratchet reads `git tag` from the root it is handed, so a
 * test that runs it against the real checkout gets opposite answers depending
 * on where that checkout sits: on `main` the version is ahead of the newest
 * tag, while the release workflow builds from the tag itself, where the version
 * equals it. Owning the tags keeps both situations reachable from either one.
 */
function taggedFixture(tags) {
  const fixture = policyFixture();
  const git = (...args) =>
    execFileSync("git", args, { cwd: fixture, stdio: "ignore" });
  git("init", "--quiet");
  git("add", "--all");
  git(
    "-c",
    "user.email=tests@ember.invalid",
    "-c",
    "user.name=Ember policy tests",
    "-c",
    "commit.gpgsign=false",
    "commit",
    "--quiet",
    "--message",
    "policy fixture",
  );
  for (const tag of tags) git("tag", tag);
  return fixture;
}

function writeManifestFixture(fixture, platformUrl) {
  const artifactPath = join(fixture, "Ember_1.2.3_x64-setup.nsis.zip");
  const artifact = Buffer.from("safe local updater fixture");
  writeFileSync(artifactPath, artifact);
  const manifestPath = join(fixture, "latest.json");
  writeFileSync(
    manifestPath,
    `${JSON.stringify({
      version: "1.2.3",
      notes: "fixture",
      pub_date: "2026-07-24T00:00:00Z",
      platforms: {
        "windows-x86_64-nsis": {
          url: platformUrl,
          signature: "signed-artifact-fixture",
        },
      },
    })}\n`,
  );
  return { artifactPath, artifact, manifestPath };
}

test("repository release versions and workflow policy agree", () => {
  const result = verifyReleasePolicy({
    root,
    tag: `v${packageVersion}`,
    requireTag: true,
  });
  assert.equal(result.version, packageVersion);
  assert.equal(result.versionAdvanced, false);
  assert.equal(result.securityEpoch, 1);
  assert.ok(result.actions > 0);
});

test("a branch ref is not mistaken for a release tag", () => {
  // CI runs these gates on `main` and on pull requests, where GITHUB_REF_NAME
  // is a branch name or `<number>/merge`. Reading either as a tag failed every
  // non-release run with "expected vX.Y.Z, got main", which is why the
  // version-ahead ratchet had never actually run anywhere.
  const original = process.env.GITHUB_REF_NAME;
  const fixture = taggedFixture(["v0.0.1"]);
  try {
    for (const ref of ["main", "42/merge", `release-${packageVersion}`]) {
      process.env.GITHUB_REF_NAME = ref;
      const result = verifyReleasePolicy({ root: fixture });
      assert.equal(result.version, packageVersion);
      assert.equal(result.latestTag, "0.0.1");
      assert.equal(
        result.versionAdvanced,
        true,
        `${ref} must leave the version-ahead comparison switched on`,
      );
    }

    // A real tag still selects release semantics: the version has to equal it,
    // so the ahead-of comparison is skipped rather than run against itself.
    process.env.GITHUB_REF_NAME = `v${packageVersion}`;
    assert.equal(
      verifyReleasePolicy({ root: fixture }).versionAdvanced,
      false,
    );

    // And a tag-shaped ref that disagrees with the manifests is still caught.
    process.env.GITHUB_REF_NAME = "v0.0.1";
    assert.throws(
      () => verifyReleasePolicy({ root: fixture }),
      /release tag: expected/,
    );
  } finally {
    if (original === undefined) delete process.env.GITHUB_REF_NAME;
    else process.env.GITHUB_REF_NAME = original;
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("a release build is not failed by the tag it is releasing", () => {
  // The release workflow checks out `vX.Y.Z`, so the declared version equals
  // the newest tag. Asserting branch semantics against the live checkout meant
  // this suite demanded the version be *ahead* of the tag being cut, and the
  // v1.5.6 verify job failed here before a build or a signature ever started.
  const original = process.env.GITHUB_REF_NAME;
  const fixture = taggedFixture([`v${packageVersion}`]);
  try {
    process.env.GITHUB_REF_NAME = `v${packageVersion}`;
    const result = verifyReleasePolicy({ root: fixture });
    assert.equal(result.latestTag, packageVersion);
    assert.equal(result.versionAdvanced, false);

    // Off the tag the very same tree is a version that was already released,
    // which is exactly what the ratchet exists to stop.
    process.env.GITHUB_REF_NAME = "main";
    assert.throws(
      () => verifyReleasePolicy({ root: fixture }),
      /is not ahead of the latest release tag/,
    );
  } finally {
    if (original === undefined) delete process.env.GITHUB_REF_NAME;
    else process.env.GITHUB_REF_NAME = original;
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("the real checkout passes in whichever context CI runs it", () => {
  // Both CI workflows run this suite: `main` and pull requests off a tag, the
  // release workflow on one. Neither may be a checkout the suite fails on.
  const result = verifyReleasePolicy({ root });
  assert.equal(result.version, packageVersion);
  assert.equal(result.securityEpoch, 1);
});

test("security epoch stays aligned between workflow and updater", () => {
  assert.equal(verifySecurityEpoch({ root }), 1);

  const fixture = policyFixture();
  try {
    const updaterPath = join(fixture, "src-tauri/src/commands/updater.rs");
    const updater = readFileSync(updaterPath, "utf8").replace(
      /const CURRENT_SECURITY_EPOCH:\s*u64\s*=\s*\d+\s*;/,
      "const CURRENT_SECURITY_EPOCH: u64 = 9;",
    );
    writeFileSync(updaterPath, updater);
    assert.throws(
      () => verifySecurityEpoch({ root: fixture }),
      /security epoch mismatch/,
    );
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

const articleId = `release-${packageVersion.split(".").join("-")}`;

function notesArticle(bullets) {
  return `
    <article class="release" id="${articleId}">
      <div class="release-notes">
        <h4>What&rsquo;s New</h4>
        <ul>${bullets.map((text) => `<li>${text}</li>`).join("")}</ul>
      </div>
    </article>`;
}

/**
 * A policy fixture whose `v1.0.0` tag speaks Ember DHT `previous` while the
 * working tree speaks `current`, with the declared version's release notes
 * replaced by `bullets` (or removed entirely when it is `null`).
 *
 * Owning both sides matters: the real checkout only ever exhibits one of these
 * situations at a time, and the interesting one — a bump whose notes forgot to
 * mention it — is by definition not a state the repository should be left in.
 */
function emberDhtFixture({ previous, current, bullets = null }) {
  const fixture = policyFixture();
  const dhtPath = join(fixture, "src-tauri/src/network/ember/dht/mod.rs");
  const setWireVersion = (value) =>
    writeFileSync(
      dhtPath,
      readFileSync(dhtPath, "utf8").replace(
        /pub const EMBER_DHT_VERSION:\s*u8\s*=\s*\d+\s*;/,
        `pub const EMBER_DHT_VERSION: u8 = ${value};`,
      ),
    );

  const docsPath = join(fixture, "docs/index.html");
  const stripped = readFileSync(docsPath, "utf8").replace(
    new RegExp(`<article\\b[^>]*id="${articleId}"[\\s\\S]*?</article>`, "i"),
    "",
  );
  writeFileSync(docsPath, bullets ? stripped + notesArticle(bullets) : stripped);

  setWireVersion(previous);
  const git = (...args) =>
    execFileSync("git", args, { cwd: fixture, stdio: "ignore" });
  git("init", "--quiet");
  git("add", "--all");
  git(
    "-c",
    "user.email=tests@ember.invalid",
    "-c",
    "user.name=Ember policy tests",
    "-c",
    "commit.gpgsign=false",
    "commit",
    "--quiet",
    "--message",
    "ember dht fixture",
  );
  git("tag", "v1.0.0");
  setWireVersion(current);
  return fixture;
}

test("an Ember DHT wire bump has to be stated in the release notes", () => {
  const fixture = emberDhtFixture({
    previous: 2,
    current: 3,
    bullets: [
      "<strong>Transfers.</strong> Failure reasons are translated rather than shown as backend English",
      "<strong>Search.</strong> A wedged diagnostics poll no longer disables the Search button",
    ],
  });
  try {
    assert.throws(
      () => verifyEmberDhtVersion({ root: fixture }),
      /wire version went from 2 .* to 3, but the .* notes .* never say so/s,
    );
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("notes that state the new wire version satisfy the check", () => {
  const fixture = emberDhtFixture({
    previous: 2,
    current: 3,
    bullets: [
      "<strong>Ember DHT version 3.</strong> The wire format changed, so this build and older ones will not see each other on the overlay until both sides update",
      "<strong>Search.</strong> A wedged diagnostics poll no longer disables the Search button",
    ],
  });
  try {
    assert.deepEqual(verifyEmberDhtVersion({ root: fixture }), {
      wireVersion: 3,
      previousWireVersion: 2,
      checked: true,
    });
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("an unbumped wire version and unwritten notes are both left alone", () => {
  // Two situations that must never fail a build: nothing moved, and the notes
  // for a freshly bumped version have not been written yet. The second is what
  // `release-notes.test.mjs` covers at tag time; requiring it here would leave
  // main red for the whole gap between a bump and its changelog.
  const unchanged = emberDhtFixture({ previous: 3, current: 3, bullets: null });
  try {
    assert.equal(verifyEmberDhtVersion({ root: unchanged }).checked, false);
  } finally {
    rmSync(unchanged, { recursive: true, force: true });
  }

  const unwritten = emberDhtFixture({ previous: 2, current: 3, bullets: null });
  try {
    assert.deepEqual(verifyEmberDhtVersion({ root: unwritten }), {
      wireVersion: 3,
      previousWireVersion: 2,
      checked: false,
    });
  } finally {
    rmSync(unwritten, { recursive: true, force: true });
  }
});

test("a release cut from a shallow checkout fails instead of skipping the wire check", () => {
  // The release workflow's default depth-1 checkout has no tag older than the
  // one being cut, so the comparison found nothing and every release passed.
  const fixture = emberDhtFixture({ previous: 2, current: 3, bullets: null });
  const shallow = mkdtempSync(join(tmpdir(), "ember-release-shallow-"));
  const original = process.env.GITHUB_REF_NAME;
  try {
    delete process.env.GITHUB_REF_NAME;
    execFileSync(
      "git",
      ["clone", "--quiet", "--depth", "1", pathToFileURL(fixture).href, shallow],
      { stdio: "ignore" },
    );
    assert.throws(
      () => verifyEmberDhtVersion({ root: shallow, requireTag: true }),
      /no full git history.*fetch-depth: 0/s,
    );
    assert.throws(
      () => verifyEmberDhtVersion({ root: shallow, tag: `v${packageVersion}` }),
      /no full git history/,
    );
    assert.equal(
      verifyEmberDhtVersion({ root: shallow }).checked,
      false,
      "off a release, missing history is still a skip",
    );
    assert.equal(
      verifyEmberDhtVersion({ root: fixture, requireTag: true }).previousWireVersion,
      2,
      "a full checkout reads the previous release",
    );
  } finally {
    if (original === undefined) delete process.env.GITHUB_REF_NAME;
    else process.env.GITHUB_REF_NAME = original;
    rmSync(fixture, { recursive: true, force: true });
    rmSync(shallow, { recursive: true, force: true });
  }
});

test("every job that runs the release policy checks out the full history", () => {
  const fixture = tamperedWorkflow(
    "          # As in `verify`: the policy gate below reads the previous release tag.\n          fetch-depth: 0\n",
    "",
  );
  try {
    assert.throws(
      () => verifyWorkflow({ root: fixture }),
      /sign-publish runs the release policy, .* must set fetch-depth: 0/,
    );
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("the declared Ember DHT wire version is the one this release ships", () => {
  // Hardcoded like the security epoch above: a bump is supposed to be noticed
  // here, not absorbed by a check that reads whatever the source happens to say.
  assert.equal(verifyEmberDhtVersion({ root }).wireVersion, 4);
});

test("a missing wire-version constant is a hard error, not a skip", () => {
  const fixture = policyFixture();
  try {
    const dhtPath = join(fixture, "src-tauri/src/network/ember/dht/mod.rs");
    writeFileSync(
      dhtPath,
      readFileSync(dhtPath, "utf8").replace(
        /pub const EMBER_DHT_VERSION:\s*u8\s*=\s*\d+\s*;/,
        "pub const EMBER_DHT_WIRE: u8 = 3;",
      ),
    );
    assert.throws(
      () => verifyEmberDhtVersion({ root: fixture }),
      /EMBER_DHT_VERSION constant not found/,
    );
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("version policy rejects stale package-lock root metadata", () => {
  const fixture = policyFixture();
  try {
    const lockPath = join(fixture, "package-lock.json");
    const lock = JSON.parse(readFileSync(lockPath, "utf8"));
    lock.packages[""].version = "0.0.1";
    writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);
    assert.throws(
      () =>
        verifyVersions({
          root: fixture,
          tag: `v${packageVersion}`,
          requireTag: true,
        }),
      /package-lock\.json root package/,
    );
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("version policy requires Linux bundle targets alongside Windows", () => {
  const fixture = policyFixture();
  try {
    const configPath = join(fixture, "src-tauri/tauri.conf.json");
    const config = JSON.parse(readFileSync(configPath, "utf8"));
    config.bundle.targets = ["nsis", "msi"];
    writeFileSync(configPath, `${JSON.stringify(config, null, 2)}\n`);
    assert.throws(
      () =>
        verifyVersions({
          root: fixture,
          tag: `v${packageVersion}`,
          requireTag: true,
        }),
      /bundle\.targets must include deb/,
    );
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

/**
 * A release directory as `sign-publish` sees it: the manifest `tauri-action`
 * just wrote, the Windows artifact behind it, and the downloaded Linux bundles
 * with the signatures the signing step put beside them.
 *
 * The bundles sit in `appimage/` and `deb/` rather than side by side because
 * that is what comes back out of `download-artifact` — `upload-artifact` keeps
 * the structure below the common ancestor of the paths it was given, and a
 * non-recursive scan of the directory finds nothing at all.
 */
function linuxReleaseFixture() {
  const fixture = mkdtempSync(join(tmpdir(), "ember-linux-platforms-"));
  const bundleDir = join(fixture, "linux-bundles");
  const artifacts = [];

  const windows = join(fixture, "Ember_1.2.3_x64-setup.exe");
  writeFileSync(windows, "windows installer bytes");
  artifacts.push(windows);

  for (const [directory, name] of [
    ["appimage", "Ember_1.2.3_amd64.AppImage"],
    ["deb", "Ember_1.2.3_amd64.deb"],
  ]) {
    mkdirSync(join(bundleDir, directory), { recursive: true });
    const path = join(bundleDir, directory, name);
    writeFileSync(path, `${name} bytes`);
    writeFileSync(`${path}.sig`, `signature for ${name}\n`);
    artifacts.push(path);
  }

  const manifestPath = join(fixture, "latest.json");
  writeFileSync(
    manifestPath,
    `${JSON.stringify({
      version: "1.2.3",
      platforms: {
        "windows-x86_64": {
          url: "https://github.com/untaimed18/Ember-P2P/releases/download/v1.2.3/Ember_1.2.3_x64-setup.exe",
          signature: "windows-signature",
        },
      },
    })}\n`,
  );
  return { fixture, bundleDir, manifestPath, artifacts };
}

const releaseBase =
  "https://github.com/untaimed18/Ember-P2P/releases/download/v1.2.3";

test("the Linux updater targets are composed from the signed bundles", () => {
  const { fixture, bundleDir, manifestPath } = linuxReleaseFixture();
  try {
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    addLinuxPlatforms({
      manifest,
      bundles: collectLinuxBundles({ directory: bundleDir }),
      appimageMinGlibc: "2.39",
    });

    assert.deepEqual(manifest.platforms["linux-x86_64-appimage-glibc"], {
      url: `${releaseBase}/Ember_1.2.3_amd64.AppImage`,
      signature: "signature for Ember_1.2.3_amd64.AppImage",
      min_glibc: "2.39",
    });
    assert.deepEqual(manifest.platforms["linux-x86_64-deb"], {
      url: `${releaseBase}/Ember_1.2.3_amd64.deb`,
      signature: "signature for Ember_1.2.3_amd64.deb",
    });

    // The absence of these keys is the point, so it is asserted rather than
    // left to the checks above. The bare key is what an install whose format
    // the bundler marker does not identify falls back to, and no artifact is
    // right for those: a `.deb` install reaching it would hand an AppImage to
    // `dpkg`, and an RPM install would hand one to `rpm`. The plain AppImage
    // key is what releases before 1.7.7 read without checking their glibc, so
    // it would hand an AppImage built for a newer one to a system that cannot
    // start it.
    assert.equal(manifest.platforms["linux-x86_64"], undefined);
    assert.equal(manifest.platforms["linux-x86_64-appimage"], undefined);
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("the AppImage entry cannot be published without the glibc it needs", () => {
  // The updater refuses a whole manifest whose gated entry states no glibc, or
  // one it cannot read, so a release with either would stop every install's
  // update check rather than only the AppImage's.
  const { fixture, bundleDir, manifestPath } = linuxReleaseFixture();
  try {
    const bundles = collectLinuxBundles({ directory: bundleDir });
    for (const appimageMinGlibc of [undefined, "", "2", "2.39.1", "v2.39", "latest", "2.39\n"]) {
      const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
      assert.throws(
        () => addLinuxPlatforms({ manifest, bundles, appimageMinGlibc }),
        /the AppImage's min_glibc must be a glibc release/,
        JSON.stringify(appimageMinGlibc),
      );
    }
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("composed Linux targets are hashed and size-bound like the Windows ones", () => {
  // The composition step writes only `url` and `signature`, exactly as
  // `tauri-action` does for Windows, and leaves `target`, `sha256` and `size`
  // to the hardening pass. If that split ever broke, a Linux user would be
  // offered an artifact whose length and digest the updater cannot check —
  // silently, because the manifest would still be signed and still parse.
  const { fixture, bundleDir, manifestPath, artifacts } = linuxReleaseFixture();
  try {
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    addLinuxPlatforms({
      manifest,
      bundles: collectLinuxBundles({ directory: bundleDir }),
      appimageMinGlibc: "2.39",
    });
    writeFileSync(manifestPath, JSON.stringify(manifest));

    const hardened = hardenManifest({
      manifestPath,
      artifactPaths: artifacts,
      securityEpoch: 1,
    });
    assert.equal(
      hardened.platforms["linux-x86_64-appimage-glibc"].min_glibc,
      "2.39",
      "hardening keeps the glibc the updater checks",
    );

    for (const [target, name] of [
      ["linux-x86_64-appimage-glibc", "Ember_1.2.3_amd64.AppImage"],
      ["linux-x86_64-deb", "Ember_1.2.3_amd64.deb"],
      ["windows-x86_64", "Ember_1.2.3_x64-setup.exe"],
    ]) {
      const bytes = Buffer.from(
        name.endsWith(".exe") ? "windows installer bytes" : `${name} bytes`,
      );
      assert.equal(hardened.platforms[target].target, target);
      assert.equal(hardened.platforms[target].size, bytes.length);
      assert.equal(
        hardened.platforms[target].sha256,
        createHash("sha256").update(bytes).digest("hex"),
      );
    }
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("a re-run of the signing job rewrites the Linux targets rather than failing", () => {
  // A retried `sign-publish` does not start from a clean manifest.
  // `tauri-action` seeds `platforms` from the `latest.json` already attached to
  // the release, so a retry after a failed upload finds the previous attempt's
  // entries — hardening fields and all — carried straight back in. Refusing
  // them left a retried release unrecoverable without deleting that asset by
  // hand, and keeping them would pair the previous run's signature with the
  // bytes this run is about to hash.
  const { fixture, bundleDir, manifestPath } = linuxReleaseFixture();
  try {
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    const bundles = collectLinuxBundles({ directory: bundleDir });
    addLinuxPlatforms({ manifest, bundles, appimageMinGlibc: "2.39" });

    Object.assign(manifest.platforms["linux-x86_64-deb"], {
      signature: "a signature from the attempt that failed",
      sha256: "a".repeat(64),
      size: 999,
    });
    // And the keys nothing writes today, which have to be cleared rather than
    // left behind if anything ever does.
    manifest.platforms["linux-x86_64"] = { url: "https://example.invalid/x", signature: "stale" };
    manifest.platforms["linux-x86_64-appimage"] = { url: "https://example.invalid/y", signature: "stale" };

    addLinuxPlatforms({ manifest, bundles, appimageMinGlibc: "2.39" });

    assert.deepEqual(manifest.platforms["linux-x86_64-deb"], {
      url: `${releaseBase}/Ember_1.2.3_amd64.deb`,
      signature: "signature for Ember_1.2.3_amd64.deb",
    });
    assert.equal(manifest.platforms["linux-x86_64"], undefined);
    assert.equal(manifest.platforms["linux-x86_64-appimage"], undefined);
    assert.ok(manifest.platforms["windows-x86_64"], "the Windows half must survive");
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("a Linux bundle with no signature beside it fails the release", () => {
  // The signature is the only thing binding those bytes to Ember's key. An
  // entry written without one is a platform the updater refuses at check time,
  // which would surface as a broken release rather than a missing signature.
  const { fixture, bundleDir } = linuxReleaseFixture();
  try {
    rmSync(join(bundleDir, "deb", "Ember_1.2.3_amd64.deb.sig"));
    assert.throws(
      () => collectLinuxBundles({ directory: bundleDir }),
      /Ember_1\.2\.3_amd64\.deb has no .* beside it/,
    );
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("two builds of one format cannot be collected into a release", () => {
  // Nothing here could say which of them the signature belongs to, and picking
  // either would publish a digest for one build against the bytes of another.
  const { fixture, bundleDir } = linuxReleaseFixture();
  try {
    writeFileSync(
      join(bundleDir, "appimage", "Ember_1.2.2_amd64.AppImage"),
      "a second build",
    );
    assert.throws(
      () => collectLinuxBundles({ directory: bundleDir }),
      /expected exactly one \.appimage bundle .*, found 2/,
    );
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

/** The release workflow with one targeted substitution applied. */
function tamperedWorkflow(from, to) {
  const fixture = policyFixture();
  const workflowPath = join(fixture, ".github/workflows/release.yml");
  const workflow = readFileSync(workflowPath, "utf8");
  assert.ok(workflow.includes(from), `release.yml no longer contains: ${from}`);
  writeFileSync(workflowPath, workflow.replace(from, to));
  return fixture;
}

test("the signing key and release write stay in the one protected job", () => {
  // These were slice checks running from `sign-publish` to the end of the file,
  // which meant they were answered by anything after it: a second job could
  // request `contents: write`, or enter the signing environment, and satisfy
  // the very checks written to stop that. Adding a Linux build job is exactly
  // the change that made the difference observable.
  for (const [from, to, expected] of [
    [
      "    name: Build the Linux .deb\n",
      "    name: Build the Linux .deb\n    environment: release-signing\n",
      /only sign-publish may enter the release-signing environment, not build-linux-deb/,
    ],
    [
      "          APPIMAGE_EXTRACT_AND_RUN: 1",
      "          APPIMAGE_EXTRACT_AND_RUN: 1\n          KEY: ${{ secrets.TAURI_SIGNING_PRIVATE_KEY }}",
      /build-linux-appimage must not reference a secret/,
    ],
  ]) {
    const fixture = tamperedWorkflow(from, to);
    try {
      assert.throws(() => verifyWorkflow({ root: fixture }), expected);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  }
});

test("every release carries its eD2K links and collection", () => {
  // Dropping either still produces a green release that looks complete to
  // anyone who can reach GitHub, and leaves those who cannot with nothing.
  for (const [from, to] of [
    ["        run: node scripts/ed2k-links.mjs\n", "        run: true\n"],
    ['          cat "$EMBER_ED2K_SECTION" >> "$notes"', "          true"],
    ['"$EMBER_ED2K_OUT_DIR"/*.emulecollection "$EMBER_ED2K_OUT_DIR"/*_release-notes.md', '"$EMBER_ED2K_OUT_DIR"/*.json'],
    ['            "$EMBER_ED2K_OUT_DIR" -type f -print0)', "            -type f -print0)"],
  ]) {
    const fixture = tamperedWorkflow(from, to);
    try {
      assert.throws(
        () => verifyWorkflow({ root: fixture }),
        /sign-publish must prepare the installers' eD2K links, sign the collection and notes, and attach them/,
      );
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  }
});

test("a release cannot be signed without the Linux packages it publishes", () => {
  // Dropping the dependency does not fail anything on its own: the draft is
  // still created and still signed, and `latest.json` still advertises whatever
  // Windows built. It is the Linux half that disappears, from a release that
  // otherwise looks complete.
  const fixture = tamperedWorkflow(
    "    needs: [verify, build, build-windows, build-linux-deb, build-linux-appimage, build-emberd]",
    "    needs: [verify, build, build-windows, build-emberd]",
  );
  try {
    assert.throws(
      () => verifyWorkflow({ root: fixture }),
      /sign-publish must depend on every build job; it is missing build-linux-deb, build-linux-appimage/,
    );
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("emberd is attached to the release and kept out of its update", () => {
  // Each of these still produces a release that looks complete. The first
  // three put emberd's packages where a step that signs bundles with the
  // updater key, or writes latest.json, would find them; the rest drop a
  // machine, or the packages themselves.
  for (const [from, to, expected] of [
    [
      "          pattern: emberd-linux-*\n          merge-multiple: true\n          path: ${{ env.EMBERD_OUT_DIR }}\n",
      "          pattern: emberd-linux-*\n          merge-multiple: true\n          path: ${{ env.EMBER_LINUX_BUNDLE_DIR }}/emberd\n",
      /download emberd's packages, and only them, to EMBERD_OUT_DIR, not emberd-linux-\* to/,
    ],
    [
      "      EMBERD_OUT_DIR: emberd-out\n",
      "      EMBERD_OUT_DIR: src-tauri/target/linux-bundles/emberd\n",
      /keep emberd's packages in an EMBERD_OUT_DIR of their own/,
    ],
    [
      `mapfile -d '' bundles < <(find "$EMBER_WINDOWS_BUNDLE_DIR" "$EMBER_LINUX_BUNDLE_DIR" \\`,
      `mapfile -d '' bundles < <(find "$EMBER_WINDOWS_BUNDLE_DIR" "$EMBER_LINUX_BUNDLE_DIR" "$EMBERD_OUT_DIR" \\`,
      /must not sign emberd's packages with the updater key/,
    ],
    [
      "    needs: [verify, build, build-windows, build-linux-deb, build-linux-appimage, build-emberd]",
      "    needs: [verify, build, build-windows, build-linux-deb, build-linux-appimage]",
      /it is missing build-emberd/,
    ],
    [
      // The container would be an x86-64 one, and so would emberd.
      "          - arch: aarch64\n            runner: ubuntu-24.04-arm\n",
      "          - arch: aarch64\n            runner: ubuntu-24.04\n",
      /build-emberd must build aarch64 on ubuntu-24\.04-arm/,
    ],
    [
      "    runs-on: ${{ matrix.runner }}\n    container: ubuntu:22.04\n",
      "    runs-on: ${{ matrix.runner }}\n    container: ubuntu:24.04\n",
      /build-emberd must build in ubuntu:22\.04/,
    ],
    [
      // Gone after April 17, 2027, and failing on chosen days before it.
      "          - arch: x86_64\n            runner: ubuntu-24.04\n",
      "          - arch: x86_64\n            runner: ubuntu-22.04\n",
      /ubuntu-22\.04 runners are retired on April 17, 2027/,
    ],
    [
      'find "$EMBER_WINDOWS_BUNDLE_DIR" "$EMBER_LINUX_BUNDLE_DIR" "$EMBERD_OUT_DIR" \\',
      'find "$EMBER_WINDOWS_BUNDLE_DIR" "$EMBER_LINUX_BUNDLE_DIR" \\',
      /attach emberd's packages to the release/,
    ],
    [
      '          sha256sum -- "${packages[@]}" > "emberd-${version}-SHA256SUMS"\n',
      "",
      /list the SHA-256 of emberd's packages/,
    ],
    [
      '        run: bash packaging/emberd/check-packages.sh "${GITHUB_REF_NAME#v}" out\n',
      "        run: true\n",
      /check the packages with check-packages\.sh/,
    ],
  ]) {
    const fixture = tamperedWorkflow(from, to);
    try {
      assert.throws(() => verifyWorkflow({ root: fixture }), expected);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  }
});

test("an emberd package in place of the desktop's never reaches latest.json", () => {
  // One `.deb` is what the count check wants, so only the name gives it away.
  const { fixture, bundleDir } = linuxReleaseFixture();
  try {
    rmSync(join(bundleDir, "deb", "Ember_1.2.3_amd64.deb"));
    rmSync(join(bundleDir, "deb", "Ember_1.2.3_amd64.deb.sig"));
    const emberd = join(bundleDir, "deb", "emberd_1.2.3_amd64.deb");
    writeFileSync(emberd, "emberd bytes");
    writeFileSync(`${emberd}.sig`, "signature for emberd\n");
    assert.throws(
      () => collectLinuxBundles({ directory: bundleDir }),
      /emberd_1\.2\.3_amd64\.deb is emberd's, not the desktop app's/,
    );
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

/** The policy fixture with emberd's image workflow changed. */
function imageFixture(from, to) {
  const fixture = policyFixture();
  const path = join(fixture, ".github/workflows/emberd-image.yml");
  const source = readFileSync(path, "utf8");
  assert.ok(source.includes(from), `emberd-image.yml no longer contains: ${from}`);
  writeFileSync(path, source.replace(from, to));
  return fixture;
}

test("emberd's image is pushed only from a published release's tarball", () => {
  for (const [from, to, expected] of [
    [
      "on:\n  release:\n    types: [published]\n",
      'on:\n  push:\n    tags: ["v*"]\n',
      /must be pushed when a release is published, and not before/,
    ],
    [
      "  workflow_dispatch:\n",
      '  push:\n    tags: ["v*"]\n  workflow_dispatch:\n',
      /must be pushed when a release is published, and not before/,
    ],
    [
      "            --build-arg EMBERD_FROM=release \\\n",
      "",
      /made from the release's tarball, checked against its SHA-256, and not compiled/,
    ],
    [
      " | sha256sum --check --strict)",
      ")",
      /made from the release's tarball, checked against its SHA-256, and not compiled/,
    ],
    [
      "      - name: Build the image\n",
      "      - name: Build emberd\n        run: cargo build --release\n\n      - name: Build the image\n",
      /emberd-image\.yml: image can write to the registry, so it must not run cargo/,
    ],
    [
      "    timeout-minutes: 5\n    permissions:\n      contents: read\n",
      "    timeout-minutes: 5\n    permissions:\n      contents: read\n      packages: write\n",
      /emberd-image\.yml: find may request read permissions only, not packages: write/,
    ],
  ]) {
    const fixture = imageFixture(from, to);
    try {
      assert.throws(() => verifyWorkflow({ root: fixture }), expected);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  }
});

test("emberd's joined image carries no annotations its machines' images cannot hold", () => {
  const joinLine = '          docker buildx imagetools create "${tags[@]}" \\\n';
  const annotated = joinLine + '            --annotation "index:org.opencontainers.image.version=$VERSION" \\\n';
  const fixture = imageFixture(joinLine, annotated);
  try {
    assert.throws(
      () => verifyWorkflow({ root: fixture }),
      /the joined image cannot carry annotations while each machine's image is pushed in Docker's format/,
    );
    const path = join(fixture, ".github/workflows/emberd-image.yml");
    const build = '            --tag "emberd:$VERSION" .\n';
    const source = readFileSync(path, "utf8");
    assert.ok(source.includes(build), `emberd-image.yml no longer contains: ${build}`);
    writeFileSync(path, source.replace(build, `            --output type=docker,oci-mediatypes=true \\\n${build}`));
    verifyWorkflow({ root: fixture });
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("each Linux format is built on its own runner, and the AppImage's glibc reaches the manifest", () => {
  for (const [from, to, expected] of [
    [
      // A 22.04 AppImage beside the 24.04 one: two AppImages, and the one a
      // newer system should get could be either.
      "          npm run tauri build -- --bundles deb \\",
      "          npm run tauri build -- --bundles appimage,deb \\",
      /build-linux-deb must build the \.deb, and only the \.deb/,
    ],
    [
      "          npm run tauri build -- --bundles appimage \\",
      "          npm run tauri build -- --bundles appimage,deb \\",
      /build-linux-appimage must build the AppImage, and only the AppImage/,
    ],
    [
      `          npm run tauri build -- --bundles appimage \\\n            --config '{"bundle":{"createUpdaterArtifacts":false}}'`,
      "          npm run tauri build -- --bundles appimage \\\n            --verbose",
      /build-linux-appimage holds no signing key, so it must disable createUpdaterArtifacts/,
    ],
    [
      // Nothing gates the .deb by glibc: built here, it installs on 22.04 and
      // does not start there.
      "    # The release policy holds this job here until then.\n    container: ubuntu:22.04\n",
      "    # The release policy holds this job here until then.\n    container: ubuntu:24.04\n",
      /build-linux-deb must stay in ubuntu:22\.04/,
    ],
    [
      // The manifest would follow the runner; the published notes would not.
      "    name: Build the Linux AppImage\n    needs: verify\n    runs-on: ubuntu-24.04\n",
      "    name: Build the Linux AppImage\n    needs: verify\n    runs-on: ubuntu-22.04\n",
      /build-linux-appimage must run on ubuntu-24\.04/,
    ],
    [
      "          EMBER_APPIMAGE_MIN_GLIBC: ${{ needs.build-linux-appimage.outputs.min-glibc }}\n",
      "",
      /sign-publish must state, as the AppImage's min_glibc, the glibc build-linux-appimage was built against/,
    ],
    [
      "      min-glibc: ${{ steps.glibc.outputs.version }}\n",
      "",
      /sign-publish must state, as the AppImage's min_glibc, the glibc build-linux-appimage was built against/,
    ],
  ]) {
    const fixture = tamperedWorkflow(from, to);
    try {
      assert.throws(() => verifyWorkflow({ root: fixture }), expected);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  }
});

test("nothing is built or installed with scripts while the signing key is present", () => {
  // Every npm install script, Vite plugin, build.rs and proc-macro that runs in
  // the signing job runs with the updater key in its environment. The Windows
  // build used to happen there, inside tauri-action.
  for (const [from, to, expected] of [
    [
      "        run: npm ci --ignore-scripts --no-audit --no-fund",
      "        run: npm ci",
      /must not run npm ci without --ignore-scripts/,
    ],
    [
      "        run: node scripts/compose-update-manifest.mjs",
      "        run: node scripts/compose-update-manifest.mjs && npm run tauri build",
      /must not build the app/,
    ],
    [
      "      - name: Download the Windows installers\n",
      "      - uses: tauri-apps/tauri-action@84b9d35b5fc46c1e45415bdb6144030364f7ebc5 # v0.6.2\n      - name: Download the Windows installers\n",
      /must not run tauri-action/,
    ],
    [
      "      - name: Download the Windows installers\n",
      "      - run: cargo build --release\n      - name: Download the Windows installers\n",
      /must not run cargo/,
    ],
  ]) {
    const fixture = tamperedWorkflow(from, to);
    try {
      assert.throws(() => verifyWorkflow({ root: fixture }), expected);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  }
});

test("the Windows installers are built without the key and signed afterwards", () => {
  for (const [from, to, expected] of [
    [
      "    name: Build Windows installers\n",
      "    name: Build Windows installers\n    environment: release-signing\n",
      /only sign-publish may enter the release-signing environment, not build-windows/,
    ],
    [
      "    needs: [verify, build, build-windows, build-linux-deb, build-linux-appimage, build-emberd]",
      "    needs: [verify, build, build-linux-deb, build-linux-appimage, build-emberd]",
      /it is missing build-windows/,
    ],
    [
      `          npm run tauri build -- --bundles nsis,msi \\\n            --config '{"bundle":{"createUpdaterArtifacts":false}}'`,
      "          npm run tauri build -- --bundles nsis,msi",
      /build-windows holds no signing key, so it must disable createUpdaterArtifacts/,
    ],
    [
      "gh release create \"$GITHUB_REF_NAME\" --draft --verify-tag",
      "gh release create \"$GITHUB_REF_NAME\" --verify-tag",
      /release must remain a draft/,
    ],
  ]) {
    const fixture = tamperedWorkflow(from, to);
    try {
      assert.throws(() => verifyWorkflow({ root: fixture }), expected);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  }
});

/** The policy fixture with the website workflow beside the release one. */
function websiteFixture(from = "", to = "") {
  const fixture = policyFixture();
  const source = readFileSync(join(root, ".github/workflows/website.yml"), "utf8");
  assert.ok(source.includes(from), `website.yml no longer contains: ${from}`);
  writeFileSync(join(fixture, ".github/workflows/website.yml"), source.replace(from, to));
  return fixture;
}

test("no workflow gets more than it needs, nor pastes values into a script", () => {
  const untouched = websiteFixture();
  try {
    verifyWorkflow({ root: untouched });
  } finally {
    rmSync(untouched, { recursive: true, force: true });
  }
  for (const fixture of [
    [
      tamperedWorkflow("permissions:\n  contents: read\n", "permissions:\n  contents: read\n  actions: write\n"),
      /release\.yml: top-level permissions must be contents: read, and only that/,
    ],
    [
      tamperedWorkflow("    name: Build the Linux .deb\n", "    name: Build the Linux .deb\n    permissions: write-all\n"),
      /build-linux-deb may request read permissions only, not write-all/,
    ],
    [
      websiteFixture("    permissions:\n      contents: write\n      pages: write\n", "    permissions: write-all\n"),
      /downloads may request contents: write and pages: write, not write-all/,
    ],
    [
      websiteFixture("      pages: write\n", "      pages: write\n      id-token: write\n"),
      /downloads may request contents: write and pages: write, not contents: write, id-token: write, pages: write/,
    ],
    [
      websiteFixture('run: node scripts/website-downloads.mjs "$TAG"', 'run: node scripts/website-downloads.mjs "${{ inputs.tag }}"'),
      /website\.yml:\d+: a run script must not interpolate/,
    ],
    [
      websiteFixture('echo "docs/index.html already offers $TAG"', 'echo "docs/index.html already offers ${{ github.event.release.tag_name }}"'),
      /website\.yml:\d+: a run script must not interpolate/,
    ],
  ].map(([fixture, expected]) => ({ fixture, expected }))) {
    try {
      assert.throws(() => verifyWorkflow({ root: fixture.fixture }), fixture.expected);
    } finally {
      rmSync(fixture.fixture, { recursive: true, force: true });
    }
  }
});

test("the job that signs where emberd comes from runs nothing else", () => {
  const attest = "    needs: [build-emberd, sign-publish]\n";
  for (const [from, to, expected] of [
    [
      "      attestations: write\n      contents: read\n      id-token: write\n",
      "      attestations: write\n      contents: write\n      id-token: write\n",
      /attest-emberd may request attestations: write and id-token: write, not attestations: write, contents: write, id-token: write/,
    ],
    [attest, "    needs: build-emberd\n", /attest-emberd must wait for build-emberd and sign-publish/],
    [
      "      - name: Record them\n",
      "      - name: Look at them\n        run: ls emberd-out\n\n      - name: Record them\n",
      /attest-emberd can sign in the repository's name/,
    ],
    [
      "      - name: Record them\n",
      "      - name: Checkout\n        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n\n      - name: Record them\n",
      /attest-emberd can sign in the repository's name/,
    ],
    // The same in YAML's other spellings.
    ...[
      '      - "run": ls emberd-out\n\n',
      "      - { name: Look, run: ls }\n\n",
      "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n\n",
    ].map((step) => [
      "      - name: Record them\n",
      `${step}      - name: Record them\n`,
      /attest-emberd can sign in the repository's name/,
    ]),
    ["  attest-emberd:\n", "  attest-something:\n", /missing attest-emberd job/],
    [
      "build-linux-appimage, build-emberd]\n",
      "build-linux-appimage, build-emberd, attest-emberd]\n",
      /sign-publish must not wait for attest-emberd/,
    ],
  ]) {
    const fixture = tamperedWorkflow(from, to);
    try {
      assert.throws(() => verifyWorkflow({ root: fixture }), expected);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  }
});

test("workflow policy rejects mutable action references", () => {
  const fixture = policyFixture();
  try {
    const workflowPath = join(fixture, ".github/workflows/release.yml");
    const workflow = readFileSync(workflowPath, "utf8").replace(
      /actions\/checkout@[0-9a-f]{40}/,
      "actions/checkout@v4",
    );
    writeFileSync(workflowPath, workflow);
    assert.throws(
      () => verifyWorkflow({ root: fixture }),
      /not pinned to a full lowercase commit SHA/,
    );
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("an action is checked however its key is written", () => {
  const sha = "3d3c42e5aac5ba805825da76410c181273ba90b1";
  const good = { action: "actions/checkout", ref: sha, comment: "v7.0.1" };
  for (const line of [
    `        uses: actions/checkout@${sha} # v7.0.1`,
    `      - uses: actions/checkout@${sha} # v7.0.1`,
    `      -   uses: actions/checkout@${sha}   # v7.0.1  `,
  ]) {
    assert.deepEqual(actionUses(line), { actions: [good], unread: [] }, line);
  }
  assert.equal(actionUses("      - uses: evil/action@main").actions[0].ref, "main");
  assert.equal(actionUses(`uses: a/b/path@${sha} # v1`).actions[0].action, "a/b/path");
  for (const text of [
    `      - "uses": evil/action@main`,
    `      - 'uses' : evil/action@main`,
    `      - uses: "evil/action@main"`,
    `      - { uses: evil/action@main }`,
    `      - {name: x, uses: evil/action@main}`,
    `      - {"uses": evil/action@main}`,
    `      - uses:\n          evil/action@main`,
    `      - uses: >-\n          evil/action@main`,
    `      - uses : evil/action@main`,
    `      - ? uses\n        : evil/action@main`,
    `      - uses: docker://alpine:latest`,
    `      - uses: ./.github/actions/local`,
    `      - uses: *anchor`,
  ]) {
    assert.deepEqual(actionUses(text), { actions: [], unread: [1] }, text);
  }
  for (const text of [
    "# uses: evil/action@main",
    "      # an action uses: a tag",
    "    # what `check-linux` uses, as a container: GitHub",
    '      - run: |\n          echo "uses: evil/action@main"\n          uses: not a key',
    "      - name: What this uses",
    "      - reuses: something",
  ]) {
    assert.deepEqual(actionUses(text), { actions: [], unread: [] }, text);
  }
  // A script ends where its indentation does.
  assert.equal(
    actionUses("      - run: |\n          true\n      - uses: evil/action@main").actions.length,
    1,
  );
});

test("a mutable reference opening a step fails the workflow policy", () => {
  for (const [step, expected] of [
    ["      - uses: evil/action@main\n", /evil\/action is not pinned to a full lowercase commit SHA/],
    ['      - "uses": evil/action@main\n', /release\.yml:\d+: write it as "uses: owner\/action@/],
  ]) {
    const fixture = tamperedWorkflow("    steps:\n", `    steps:\n${step}`);
    try {
      assert.throws(() => verifyWorkflow({ root: fixture }), expected);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  }
});

test("manifest hardening binds target, size, hash, and security epoch", () => {
  const fixture = mkdtempSync(join(tmpdir(), "ember-update-manifest-"));
  try {
    const { artifactPath, artifact, manifestPath } = writeManifestFixture(
      fixture,
      `https://example.invalid/${encodeURIComponent(
        "Ember_1.2.3_x64-setup.nsis.zip",
      )}`,
    );

    const hardened = hardenManifest({
      manifestPath,
      artifactPaths: [artifactPath],
      securityEpoch: 1,
    });
    const platform = hardened.platforms["windows-x86_64-nsis"];
    assert.equal(hardened.security_epoch, 1);
    assert.equal(platform.target, "windows-x86_64-nsis");
    assert.equal(platform.size, artifact.length);
    assert.equal(
      platform.sha256,
      createHash("sha256").update(artifact).digest("hex"),
    );
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("artifact collection resolves supplied and discovered paths", () => {
  // The release job reaches this through main(), which the hardening tests
  // below bypass by passing artifactPaths directly. A `.map(resolve)` here once
  // failed the signing job on every release while those tests stayed green.
  const fixture = mkdtempSync(join(tmpdir(), "ember-artifact-paths-"));
  try {
    const bundle = join(fixture, "src-tauri/target/release/bundle/nsis");
    mkdirSync(bundle, { recursive: true });
    const discovered = join(bundle, "Ember_1.2.3_x64-setup.nsis.zip");
    writeFileSync(discovered, "discovered");
    const supplied = join(fixture, "Ember_1.2.3_x64-setup.exe");
    writeFileSync(supplied, "supplied");

    const collected = collectArtifactPaths({
      root: fixture,
      suppliedPaths: [supplied, discovered, join(fixture, "absent.zip")],
    });

    assert.deepEqual([...collected].sort(), [discovered, supplied].sort());
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

test("artifact path parsing accepts JSON and newline-separated output", () => {
  assert.deepEqual(parseArtifactPaths('["/a/one.zip","/b/two.exe"]'), [
    "/a/one.zip",
    "/b/two.exe",
  ]);
  assert.deepEqual(parseArtifactPaths("/a/one.zip\n/b/two.exe"), [
    "/a/one.zip",
    "/b/two.exe",
  ]);
  assert.deepEqual(parseArtifactPaths("  "), []);
});

test("manifest hardening rejects unsafe artifact URLs", () => {
  for (const platformUrl of [
    `http://example.invalid/${encodeURIComponent("Ember_1.2.3_x64-setup.nsis.zip")}`,
    `https://user:pass@example.invalid/${encodeURIComponent("Ember_1.2.3_x64-setup.nsis.zip")}`,
    `https://example.invalid/${encodeURIComponent("Ember_1.2.3_x64-setup.nsis.zip")}#frag`,
  ]) {
    const fixture = mkdtempSync(join(tmpdir(), "ember-update-manifest-unsafe-"));
    try {
      const { artifactPath, manifestPath } = writeManifestFixture(
        fixture,
        platformUrl,
      );
      assert.throws(
        () =>
          hardenManifest({
            manifestPath,
            artifactPaths: [artifactPath],
            securityEpoch: 1,
          }),
        /unsafe artifact URL/,
      );
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  }
});
