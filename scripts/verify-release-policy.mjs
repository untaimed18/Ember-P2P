#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { extractReleaseNotes } from "./release-notes.mjs";

const scriptRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const VERSION_RE = /^\d+\.\d+\.\d+$/;
const RELEASE_TAG_RE = /^v\d+\.\d+\.\d+$/;

/**
 * The release tag from the environment, if this build is running on one.
 *
 * `GITHUB_REF_NAME` is the tag only on a tagged build; on a push to `main` it
 * is `main`, and on a pull request it is `<number>/merge`. Reading those as a
 * tag made every non-release run fail with "expected v1.2.3, got main", which
 * is why the checks below could only ever be run from the release workflow.
 * An explicit `--tag` is honoured exactly as given, mismatch included.
 */
function envReleaseTag() {
  const ref = process.env.GITHUB_REF_NAME;
  return ref && RELEASE_TAG_RE.test(ref) ? ref : null;
}

function read(root, relativePath) {
  return readFileSync(join(root, relativePath), "utf8");
}

function packageTable(toml, relativePath, errors) {
  const header = toml.match(/^\[package\]\s*$/m);
  if (!header) {
    errors.push(`${relativePath}: missing [package] table`);
    return "";
  }
  const afterHeader = toml
    .slice(header.index + header[0].length)
    .replace(/^\r?\n/, "");
  const nextTable = afterHeader.search(/^\[/m);
  return nextTable >= 0 ? afterHeader.slice(0, nextTable) : afterHeader;
}

function tomlString(table, key, relativePath, errors) {
  const match = table.match(new RegExp(`^${key}\\s*=\\s*"([^"]+)"\\s*$`, "m"));
  if (!match) {
    errors.push(`${relativePath}: missing ${key}`);
    return null;
  }
  return match[1];
}

function cargoLockRootVersion(lock, packageName, errors) {
  const blocks = lock.split(/(?=^\[\[package\]\]\s*$)/m);
  const candidates = blocks.filter((block) => {
    const name = block.match(/^name\s*=\s*"([^"]+)"\s*$/m)?.[1];
    return name === packageName;
  });
  if (candidates.length !== 1) {
    errors.push(
      `src-tauri/Cargo.lock: expected one root package named ${packageName}, found ${candidates.length}`,
    );
    return null;
  }
  return tomlString(
    candidates[0],
    "version",
    "src-tauri/Cargo.lock root package",
    errors,
  );
}

export function verifyVersions({
  root = scriptRoot,
  tag = null,
  requireTag = false,
} = {}) {
  const errors = [];
  const packageJson = JSON.parse(read(root, "package.json"));
  const packageLock = JSON.parse(read(root, "package-lock.json"));
  const tauriConfig = JSON.parse(read(root, "src-tauri/tauri.conf.json"));
  const cargoToml = read(root, "src-tauri/Cargo.toml");
  const cargoLock = read(root, "src-tauri/Cargo.lock");
  const cargoPackage = packageTable(cargoToml, "src-tauri/Cargo.toml", errors);
  const cargoName = tomlString(
    cargoPackage,
    "name",
    "src-tauri/Cargo.toml [package]",
    errors,
  );
  const cargoVersion = tomlString(
    cargoPackage,
    "version",
    "src-tauri/Cargo.toml [package]",
    errors,
  );
  const lockRootVersion = cargoName
    ? cargoLockRootVersion(cargoLock, cargoName, errors)
    : null;

  const version = packageJson.version;
  if (typeof version !== "string" || !VERSION_RE.test(version)) {
    errors.push(
      `package.json: version must be exact major.minor.patch, got ${String(version)}`,
    );
  }

  const values = [
    ["package-lock.json top-level", packageLock.version],
    ["package-lock.json root package", packageLock.packages?.[""]?.version],
    ["src-tauri/Cargo.toml [package]", cargoVersion],
    ["src-tauri/Cargo.lock root package", lockRootVersion],
    ["src-tauri/tauri.conf.json", tauriConfig.version],
  ];
  for (const [label, value] of values) {
    if (value !== version) {
      errors.push(`${label}: expected ${version}, got ${String(value)}`);
    }
  }

  const wixVersion = tauriConfig.bundle?.windows?.wix?.version;
  const expectedWix = `${version}.0`;
  if (wixVersion !== expectedWix) {
    errors.push(
      `src-tauri/tauri.conf.json WiX version: expected ${expectedWix}, got ${String(wixVersion)}`,
    );
  }

  const targets = tauriConfig.bundle?.targets;
  const requiredTargets = ["nsis", "msi", "deb", "appimage"];
  if (!Array.isArray(targets)) {
    errors.push("src-tauri/tauri.conf.json bundle.targets must be an array");
  } else {
    for (const target of requiredTargets) {
      if (!targets.includes(target)) {
        errors.push(
          `src-tauri/tauri.conf.json bundle.targets must include ${target}`,
        );
      }
    }
  }

  const effectiveTag = tag ?? envReleaseTag();
  if (requireTag && !effectiveTag) {
    errors.push(
      "release tag is required (pass --tag vX.Y.Z or set GITHUB_REF_NAME)",
    );
  }
  if (effectiveTag) {
    const expectedTag = `v${version}`;
    if (effectiveTag !== expectedTag) {
      errors.push(`release tag: expected ${expectedTag}, got ${effectiveTag}`);
    }
  }

  if (errors.length) {
    throw new Error(`Release version policy failed:\n- ${errors.join("\n- ")}`);
  }
  return version;
}

/** Split `1.2.3` into comparable numbers. */
function parseVersion(version) {
  return version.split(".").map((part) => Number(part));
}

/** -1, 0 or 1 comparing two `major.minor.patch` strings. */
function compareVersions(a, b) {
  const left = parseVersion(a);
  const right = parseVersion(b);
  for (let index = 0; index < 3; index += 1) {
    if (left[index] !== right[index]) return left[index] < right[index] ? -1 : 1;
  }
  return 0;
}

/** Every `X.Y.Z` release tag in the repository, tag prefix stripped. */
function releaseTags(root) {
  let output;
  try {
    output = execFileSync("git", ["tag", "--list", "v*.*.*"], {
      cwd: root,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
  } catch {
    // No git, no repository, or no tags: nothing to compare against. Callers
    // treat that as "cannot check" rather than as a failure, so a source
    // tarball build is not blocked by the absence of history.
    return [];
  }
  return output
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => /^v\d+\.\d+\.\d+$/.test(line))
    .map((line) => line.slice(1));
}

/**
 * Fail unless this checkout carries the history and tags that the checks
 * against the previous release read.
 *
 * Off a release, a checkout without them is treated as "cannot check", so a
 * source tarball build is not blocked. Cutting a release is different: the
 * default `actions/checkout` fetches one commit, where `git tag` finds nothing
 * older than the tag being cut, and the Ember DHT check below silently passed
 * every release build that way.
 */
function requireReleaseHistory(root) {
  let shallow;
  try {
    shallow = execFileSync("git", ["rev-parse", "--is-shallow-repository"], {
      cwd: root,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    shallow = null;
  }
  if (shallow !== "false") {
    throw new Error(
      "Release history policy failed:\n- this checkout has no full git history, so the previous " +
        "release cannot be compared against; check out with fetch-depth: 0",
    );
  }
}

/** The highest `vX.Y.Z` tag in the repository, or `null` if there are none. */
function latestReleaseTag(root) {
  const versions = releaseTags(root);
  if (versions.length === 0) return null;
  return versions.reduce((best, next) =>
    compareVersions(next, best) > 0 ? next : best,
  );
}

/**
 * The newest release tag strictly older than `version`.
 *
 * Deliberately not `latestReleaseTag`: the release workflow builds from the tag
 * it is cutting, where the newest tag *is* the declared version, and comparing
 * a release against itself would report no change and skip every check below.
 */
function previousReleaseTag(root, version) {
  const older = releaseTags(root).filter(
    (tag) => compareVersions(tag, version) < 0,
  );
  if (older.length === 0) return null;
  return older.reduce((best, next) =>
    compareVersions(next, best) > 0 ? next : best,
  );
}

/**
 * Between releases the declared version must be higher than the newest release
 * tag.
 *
 * `verifyVersions` only proves the five manifests agree with each other, which
 * they also do when nothing was bumped at all. Ten commits of work once sat on
 * develop still declaring the released version: two builds reported the same
 * number while differing in their DHT wire format and in whether the overlay was
 * on by default, so the updater could not tell them apart and neither could a
 * bug report.
 *
 * On a tagged release (`--require-tag` / `GITHUB_REF_NAME=vX.Y.Z`) this check
 * is skipped: the version must *equal* the tag being cut (enforced by
 * `verifyVersions`), and being ahead of that same tag is impossible.
 */
export function verifyVersionAdvanced({
  root = scriptRoot,
  tag = null,
  requireTag = false,
} = {}) {
  const version = JSON.parse(read(root, "package.json")).version;
  const latest = latestReleaseTag(root);
  if (!latest) return { version, latestTag: null, checked: false };

  const effectiveTag = tag ?? envReleaseTag();
  const cuttingRelease =
    requireTag || (effectiveTag != null && effectiveTag === `v${version}`);
  if (cuttingRelease) {
    return { version, latestTag: latest, checked: false };
  }

  if (compareVersions(version, latest) <= 0) {
    throw new Error(
      `Release version policy failed:\n- package.json version ${version} is not ahead of the ` +
        `latest release tag v${latest}; run \`npm run bump-version <next>\``,
    );
  }
  return { version, latestTag: latest, checked: true };
}

/**
 * Every workflow in the repository, newest-named last.
 *
 * Pinning and default permissions are properties of the whole Actions surface,
 * not of the release workflow alone: a mutable `uses:` in a workflow that runs
 * on pull requests hands the same supply-chain foothold to an attacker, on a
 * machine that shares a repository with the signing job.
 */
function workflowFiles(root) {
  return readdirSync(join(root, ".github", "workflows"))
    .filter((name) => /\.ya?ml$/.test(name))
    .sort()
    .map((name) => ({
      path: `.github/workflows/${name}`,
      source: read(root, `.github/workflows/${name}`),
    }));
}

/** Every job the release workflow must still have, in dependency order. */
const REQUIRED_JOBS = [
  "verify",
  "build",
  "build-windows",
  "build-linux-deb",
  "build-linux-appimage",
  "build-emberd",
  "sign-publish",
];

/**
 * What `sign-publish` must never do: anything that runs the dependency tree's
 * code, or compiles, while the signing key is in the job's environment. The
 * lockfile-pinned Tauri CLI, installed with install scripts off, is the one
 * package it executes.
 */
const SIGNING_JOB_FORBIDDEN = [
  [/tauri-apps\/tauri-action/, "run tauri-action, which builds with the key present"],
  [/\btauri\s+build\b/, "build the app"],
  [/\bcargo\s/, "run cargo"],
  [/rust-toolchain|rust-cache/, "set up a Rust toolchain"],
  [/\bnpm\s+(?:install|i|add)\b/, "npm install packages"],
  [/\bnpm\s+ci\b(?![^\n]*--ignore-scripts)/, "run npm ci without --ignore-scripts"],
  [/\bnpm\s+run\b/, "run package.json scripts"],
];

/**
 * The release workflow's jobs, each mapped to its own body.
 *
 * The checks below used to read one slice running from `sign-publish` to the
 * end of the file, which quietly stopped meaning what it said as soon as a
 * second job could follow it: "only sign-publish may request contents: write"
 * was satisfied by *any* job after it doing so, and the dependency check could
 * be answered by a `needs:` belonging to something else. Splitting first is
 * what lets each check below name the job it is actually about.
 *
 * Sliced from `jobs:` rather than the whole file, because `on:` nests `push:`
 * at the same two-space indent that job names use.
 */
function releaseJobs(source) {
  const jobsIndex = source.indexOf("\njobs:");
  const body = jobsIndex >= 0 ? source.slice(jobsIndex) : "";
  const headers = [...body.matchAll(/^ {2}([A-Za-z][\w-]*):[ \t]*$/gm)];
  return new Map(
    headers.map((header, index) => [
      header[1],
      body.slice(
        header.index + header[0].length,
        index + 1 < headers.length ? headers[index + 1].index : body.length,
      ),
    ]),
  );
}

/**
 * The write permissions a job may hold, by workflow and job, exactly: every
 * other job reads only. The release write is the signing job's; the website
 * job commits docs/index.html to `main` and asks Pages to rebuild; emberd's
 * image jobs push to the container registry. `attest-emberd` signs GitHub's
 * record of where emberd's packages come from, and can write nothing else.
 */
const JOB_WRITE_PERMISSIONS = {
  ".github/workflows/release.yml": {
    "sign-publish": ["contents: write"],
    "attest-emberd": ["attestations: write", "id-token: write"],
  },
  ".github/workflows/website.yml": { downloads: ["contents: write", "pages: write"] },
  ".github/workflows/emberd-image.yml": { image: ["packages: write"], publish: ["packages: write"] },
};

/**
 * The entries of the `permissions:` block starting at `indent` in `text`, or
 * the inline value (`write-all`) as a single entry. `null` when there is none.
 */
function permissionEntries(text, indent) {
  const lines = text.split(/\r?\n/);
  const header = new RegExp(`^ {${indent}}permissions:[ \\t]*(.*?)[ \\t]*(?:#.*)?$`);
  const at = lines.findIndex((line) => header.test(line));
  if (at < 0) return null;
  const inline = lines[at].match(header)[1];
  if (inline) return [inline];
  const entries = [];
  for (const line of lines.slice(at + 1)) {
    if (!line.trim()) continue;
    const entry = line.match(new RegExp(`^ {${indent + 2}}(\\S[^#]*?)[ \\t]*(?:#.*)?$`));
    if (!entry) break;
    entries.push(entry[1].replace(/:\s+/, ": "));
  }
  return entries;
}

/**
 * Lines of `run:` scripts that interpolate an expression. A `${{ }}` in a
 * script is pasted into the shell before it runs, so a tag name, a release
 * title or a dispatch input could carry commands; values go through `env:`.
 */
function runExpressions(source) {
  const found = [];
  const lines = source.split(/\r?\n/);
  let block = -1;
  lines.forEach((line, index) => {
    const run = line.match(/^(\s*)(?:-\s+)?["']?run["']?\s*:[ \t]*(.*)$/);
    if (run) {
      if (run[2].includes("${{")) found.push(index + 1);
      block = /^[|>]/.test(run[2]) ? run[1].length : -1;
      return;
    }
    if (block < 0) return;
    if (line.trim() && line.length - line.trimStart().length <= block) {
      block = -1;
    } else if (line.includes("${{")) {
      found.push(index + 1);
    }
  });
  return found;
}

/**
 * Every `uses` key in a workflow: `actions` for those written the one way this
 * policy reads, `unread` for the lines of any written another way.
 *
 * YAML has many spellings of the same key: `- uses:` opening a step, quotes
 * around the key or the value, `{ uses: … }`, the value on the next line. A
 * pattern for one of them passed over the rest in silence, a mutable tag in
 * any of them included, so whatever looks like the key and does not read is
 * reported rather than skipped. That takes in `docker://` images and local
 * `./` actions, which name no commit. Comments and the text of `run: |`
 * scripts are not keys.
 */
export function actionUses(source) {
  const actions = [];
  const unread = [];
  let scriptColumn = -1;
  source.split(/\r?\n/).forEach((line, index) => {
    const text = line.trim();
    if (!text) return;
    if (scriptColumn >= 0) {
      if (line.length - line.trimStart().length > scriptColumn) return;
      scriptColumn = -1;
    }
    if (text.startsWith("#")) return;
    const script = line.match(/^(\s*(?:-\s+)?)["']?run["']?\s*:\s*[|>][-+\d]*\s*(?:#.*)?$/);
    if (script) {
      scriptColumn = script[1].length;
      return;
    }
    const code = line.replace(/\s#.*$/, "");
    if (!/(?:^|[\s{,?-])(["']?)uses\1\s*(?::(?:\s|$)|$)/.test(code)) return;
    const read = line.match(
      /^\s*(?:-\s+)?uses:\s+([A-Za-z0-9][\w.-]*(?:\/[\w.-]+)+)@([^\s#'"]+)(?:\s+#\s*(.*?))?\s*$/,
    );
    if (read) actions.push({ action: read[1], ref: read[2], comment: read[3] });
    else if (/["']?uses["']?\s*:|\?\s*["']?uses/.test(code)) unread.push(index + 1);
  });
  return { actions, unread };
}

export function verifyWorkflow({ root = scriptRoot } = {}) {
  const errors = [];
  let actions = 0;

  for (const { path, source } of workflowFiles(root)) {
    const { actions: actionLines, unread } = actionUses(source);
    if (actionLines.length === 0) {
      errors.push(`${path} has no actions to verify`);
    }
    for (const line of unread) {
      errors.push(
        `${path}:${line}: write it as "uses: owner/action@<full commit SHA> # version", unquoted and on one line, so that its pin can be checked`,
      );
    }
    actions += actionLines.length;
    for (const { action, ref, comment } of actionLines) {
      if (!/^[0-9a-f]{40}$/.test(ref)) {
        errors.push(
          `${path}: ${action} is not pinned to a full lowercase commit SHA (got ${ref})`,
        );
      }
      if (!comment?.trim()) {
        errors.push(
          `${path}: ${action}@${ref} is missing a human-readable version comment`,
        );
      }
    }

    const checkoutCount = actionLines.filter(
      ({ action }) => action === "actions/checkout",
    ).length;
    const noCredentialCount = (
      source.match(/^\s*persist-credentials:\s*false\s*$/gm) ?? []
    ).length;
    if (checkoutCount === 0 || noCredentialCount !== checkoutCount) {
      errors.push(`${path}: every checkout must set persist-credentials: false`);
    }

    const jobsIndex = source.indexOf("\njobs:");
    const topLevel = jobsIndex >= 0 ? source.slice(0, jobsIndex) : source;
    const topPermissions = permissionEntries(topLevel, 0);
    if (topPermissions?.length !== 1 || topPermissions[0] !== "contents: read") {
      errors.push(`${path}: top-level permissions must be contents: read, and only that`);
    }
    for (const line of runExpressions(source)) {
      errors.push(`${path}:${line}: a run script must not interpolate \${{ }}; pass the value through env`);
    }
    // Jobs that need its glibc run in an `ubuntu:22.04` container instead.
    for (const [, runner] of source.matchAll(/^\s*(?:runs-on|runner):\s*(ubuntu-22\.04(?:-arm)?)\s*$/gm)) {
      errors.push(`${path}: ${runner} runners are retired on April 17, 2027; build in an ubuntu:22.04 container on a newer one`);
    }

    for (const [name, body] of releaseJobs(source)) {
      const entries = permissionEntries(body, 4) ?? [];
      const writes = entries.filter((entry) => !/:\s*(read|none)$/.test(entry)).sort();
      const allowed = [...(JOB_WRITE_PERMISSIONS[path]?.[name] ?? [])].sort();
      if (writes.join() !== allowed.join()) {
        errors.push(
          `${path}: ${name} may request ${allowed.length ? allowed.join(" and ") : "read permissions only"}, not ${writes.join(", ") || "less"}`,
        );
      }
      if (
        body.includes("scripts/verify-release-policy.mjs") &&
        !/^\s*fetch-depth:\s*0\s*$/m.test(body)
      ) {
        errors.push(
          `${path}: ${name} runs the release policy, which reads earlier tags, so its checkout must set fetch-depth: 0`,
        );
      }
    }
  }

  const workflow = read(root, ".github/workflows/release.yml");
  const jobs = releaseJobs(workflow);
  for (const job of REQUIRED_JOBS) {
    if (!jobs.has(job)) errors.push(`missing ${job} job`);
  }

  const signJob = jobs.get("sign-publish") ?? "";
  if (!/^\s{4}environment:\s*release-signing\s*$/m.test(signJob)) {
    errors.push(
      "sign-publish must use the protected release-signing environment",
    );
  }
  if (!/permissions:\s*\r?\n\s{6}contents:\s*write\b/.test(signJob)) {
    errors.push("sign-publish must request contents: write");
  }

  // The privileges above are only worth anything if they stay where they are.
  // Every other job builds or checks something and needs neither the signing
  // key nor the ability to write a release, so the absence is asserted job by
  // job rather than inferred from sign-publish having them.
  for (const [name, body] of jobs) {
    if (name === "sign-publish") continue;
    if (/^\s{6}contents:\s*write\b/m.test(body)) {
      errors.push(`only sign-publish may request contents: write, not ${name}`);
    }
    if (/^\s{4}environment:\s*release-signing\s*$/m.test(body)) {
      errors.push(
        `only sign-publish may enter the release-signing environment, not ${name}`,
      );
    }
    if (body.includes("secrets.")) {
      errors.push(`${name} must not reference a secret`);
    }
  }

  const needs = signJob.match(/^\s{4}needs:\s*\[([^\]]*)\]\s*$/m);
  const declared = needs ? needs[1].split(",").map((job) => job.trim()) : [];
  const undeclared = REQUIRED_JOBS.filter(
    (job) => job !== "sign-publish" && !declared.includes(job),
  );
  if (undeclared.length) {
    errors.push(
      `sign-publish must depend on every build job; it is missing ${undeclared.join(", ")}`,
    );
  }
  if (
    !/\bgh\s+release\s+create\b[^\n]*--draft\b/.test(signJob) ||
    /--draft=false\b/.test(signJob)
  ) {
    errors.push("release must remain a draft");
  }
  for (const [pattern, what] of SIGNING_JOB_FORBIDDEN) {
    if (pattern.test(signJob)) {
      errors.push(`sign-publish holds the signing key, so it must not ${what}`);
    }
  }

  // The key-free half of the same guarantee: the Windows installers are built
  // where no key exists, so the bundler must not be asked for signatures.
  const windowsJob = jobs.get("build-windows") ?? "";
  if (!/--bundles\s+nsis,msi\b/.test(windowsJob)) {
    errors.push("build-windows must build both the NSIS and MSI installers");
  }
  if (!/"createUpdaterArtifacts"\s*:\s*false/.test(windowsJob)) {
    errors.push(
      "build-windows holds no signing key, so it must disable createUpdaterArtifacts",
    );
  }
  if (!signJob.includes("scripts/compose-update-manifest.mjs")) {
    errors.push("sign-publish must compose the Windows updater targets into latest.json");
  }

  // A Linux release is several things that have to stay together: both formats
  // built, each on its own runner, neither of them asking a keyless runner to
  // produce updater signatures, and both reaching the manifest. Dropping any
  // one of them still produces a green release — one that silently stops
  // offering Linux users an update, or offers them an artifact with no
  // signature to verify.
  const debJob = jobs.get("build-linux-deb") ?? "";
  const appImageJob = jobs.get("build-linux-appimage") ?? "";
  if (!/--bundles\s+deb\s/.test(debJob)) {
    errors.push("build-linux-deb must build the .deb, and only the .deb");
  }
  if (!/--bundles\s+appimage\s/.test(appImageJob)) {
    errors.push("build-linux-appimage must build the AppImage, and only the AppImage");
  }
  for (const [name, body] of [["build-linux-deb", debJob], ["build-linux-appimage", appImageJob]]) {
    if (!/"createUpdaterArtifacts"\s*:\s*false/.test(body)) {
      errors.push(
        `${name} holds no signing key, so it must disable createUpdaterArtifacts`,
      );
    }
  }
  if (!signJob.includes("scripts/add-linux-platforms.mjs")) {
    errors.push(
      "sign-publish must add the Linux updater targets to latest.json",
    );
  }
  // A `.deb` before 1.8.0 checks no glibc before it takes an update, so a
  // `.deb` built on a newer distro installs on an older one and then cannot
  // start. Until a newer build goes out under the gated entry 1.8.0 reads, the
  // plain one stays in the distro every earlier `.deb` was built on: a
  // container of it, now that GitHub retires the runner.
  if (!/^\s{4}container:\s*ubuntu:22\.04\s*$/m.test(debJob)) {
    errors.push(
      "build-linux-deb must stay in ubuntu:22.04: nothing stops a .deb built against a newer glibc reaching an older system",
    );
  }
  // The manifest states the glibc the AppImage's runner measured, but the
  // eD2K notes, the website's download line and the guide say 2.39 in words.
  if (!/^\s{4}runs-on:\s*ubuntu-24\.04\s*$/m.test(appImageJob)) {
    errors.push(
      "build-linux-appimage must run on ubuntu-24.04: the eD2K notes, the website and the guide give its glibc as 2.39, so they move with it",
    );
  }
  // The AppImage's entry is the one that may name a newer glibc, and the
  // updater refuses a manifest whose gated entry states none, so the value the
  // AppImage's runner measured has to reach the step that writes the entry.
  if (
    !/^\s{6}min-glibc:\s*\$\{\{\s*steps\.glibc\.outputs\.version\s*\}\}\s*$/m.test(appImageJob) ||
    !/^\s+EMBER_APPIMAGE_MIN_GLIBC:\s*\$\{\{\s*needs\.build-linux-appimage\.outputs\.min-glibc\s*\}\}\s*$/m.test(signJob)
  ) {
    errors.push(
      "sign-publish must state, as the AppImage's min_glibc, the glibc build-linux-appimage was built against",
    );
  }
  // Where GitHub cannot be reached, these are the only way to the installers:
  // a release without them silently strands those users on the old version.
  if (
    !signJob.includes("run: node scripts/ed2k-links.mjs") ||
    !signJob.includes('cat "$EMBER_ED2K_SECTION" >> "$notes"') ||
    !signJob.includes('"$EMBER_ED2K_OUT_DIR"/*.emulecollection "$EMBER_ED2K_OUT_DIR"/*_release-notes.md') ||
    !signJob.includes('"$EMBER_ED2K_OUT_DIR" -type f')
  ) {
    errors.push(
      "sign-publish must prepare the installers' eD2K links, sign the collection and notes, and attach them",
    );
  }

  // emberd ships beside the desktop app and outside its update. The updater
  // installs whatever latest.json names for its platform, so an emberd
  // package that reached a bundle folder would be signed with the updater key
  // and could be handed to every desktop install as Ember itself.
  const emberdJob = jobs.get("build-emberd") ?? "";
  if (
    !emberdJob.includes("--no-default-features --features server --bin emberd") ||
    !emberdJob.includes("packaging/emberd/package.sh") ||
    !emberdJob.includes("packaging/emberd/check-packages.sh")
  ) {
    errors.push(
      "build-emberd must build emberd, package it with packaging/emberd/package.sh and check the packages with check-packages.sh",
    );
  }
  if (!/^\s{4}container:\s*ubuntu:22\.04\s*$/m.test(emberdJob)) {
    errors.push("build-emberd must build in ubuntu:22.04: the docs give emberd's glibc as 2.35");
  }
  // The container runs on the runner's machine, so the runner is the arch.
  for (const [arch, runner] of [["x86_64", "ubuntu-24.04"], ["aarch64", "ubuntu-24.04-arm"]]) {
    if (!new RegExp(`^ +- arch: ${arch}[ \\t]*\\r?\\n +runner: ${runner}[ \\t]*$`, "m").test(emberdJob)) {
      errors.push(`build-emberd must build ${arch} on ${runner}, a runner of that machine`);
    }
  }
  const emberdDir = signJob.match(/^ {6}EMBERD_OUT_DIR:[ \t]*(\S+)[ \t]*$/m)?.[1]?.replace(/^\.\//, "");
  const bundleDirs = [...signJob.matchAll(/^ {6}EMBER_\w+_DIR:[ \t]*(\S+)[ \t]*$/gm)].map(([, dir]) => dir);
  const within = (inner, outer) => inner === outer || inner.startsWith(`${outer}/`);
  if (
    !emberdDir ||
    within(emberdDir, "src-tauri/target") ||
    bundleDirs.some((dir) => within(emberdDir, dir) || within(dir, emberdDir))
  ) {
    errors.push(
      "sign-publish must keep emberd's packages in an EMBERD_OUT_DIR of their own, outside src-tauri/target, where nothing that signs bundles or writes latest.json looks",
    );
  }
  const signSteps = signJob.split(/\r?\n(?= {6}- )/);
  const downloads = signSteps.filter((step) => step.includes("actions/download-artifact@"));
  for (const step of downloads) {
    const artifact = step.match(/^ {10}(?:name|pattern):[ \t]*(\S+)/m)?.[1] ?? "";
    const path = step.match(/^ {10}path:[ \t]*(.+?)[ \t]*$/m)?.[1] ?? "";
    if (artifact.startsWith("emberd") !== (path === "${{ env.EMBERD_OUT_DIR }}")) {
      errors.push(
        `sign-publish must download emberd's packages, and only them, to EMBERD_OUT_DIR, not ${artifact || "an artifact"} to ${path || "nowhere"}`,
      );
    }
  }
  if (!downloads.some((step) => /^ {10}pattern:[ \t]*emberd-linux-\*[ \t]*$/m.test(step))) {
    errors.push("sign-publish must download emberd's packages");
  }
  for (const step of signSteps) {
    if (
      /tauri signer sign|compose-update-manifest|add-linux-platforms|harden-update-manifest|ed2k-links\.mjs/.test(step) &&
      step.includes("EMBERD_OUT_DIR")
    ) {
      errors.push(
        "sign-publish must not sign emberd's packages with the updater key, link them over eD2K or put them in latest.json",
      );
    }
  }
  if (!signJob.includes('sha256sum -- "${packages[@]}" > "emberd-${version}-SHA256SUMS"')) {
    errors.push("sign-publish must list the SHA-256 of emberd's packages, which emberd-image.yml checks a tarball against");
  }
  const attach = signSteps.find((step) => step.includes('gh release upload "$GITHUB_REF_NAME" "${assets[@]}"')) ?? "";
  if (!attach.includes('"$EMBERD_OUT_DIR"')) {
    errors.push("sign-publish must attach emberd's packages to the release");
  }

  // `id-token: write` lets whatever runs in the job sign in this repository's
  // name, so nothing runs there but GitHub's own two actions. And it records
  // what is on the release, once that is made, without holding it up.
  const attestJob = jobs.get("attest-emberd");
  if (attestJob === undefined) {
    errors.push("missing attest-emberd job: emberd's guide tells people to check a download against its record");
  } else {
    if (!/^ {4}needs:[ \t]*\[build-emberd, sign-publish\][ \t]*$/m.test(attestJob)) {
      errors.push("attest-emberd must wait for build-emberd and sign-publish, and record only what a release holds");
    }
    const { actions: attestUses, unread } = actionUses(attestJob);
    const used = attestUses.map(({ action }) => action);
    if (
      unread.length ||
      /(?:^|[\s{,])["']?run["']?\s*:/m.test(attestJob) ||
      used.join() !== "actions/download-artifact,actions/attest"
    ) {
      errors.push("attest-emberd can sign in the repository's name, so it must only download emberd's packages and attest them");
    }
    if (declared.includes("attest-emberd")) {
      errors.push("sign-publish must not wait for attest-emberd: a release is whole without the record");
    }
  }

  // emberd's image can write to the registry, so it is held to what the
  // signing job is: nothing compiled, nothing installed with scripts. It is
  // made from the tarball the release holds, and only once the release is
  // published, so `latest` never moves to a draft nobody reviewed.
  const imagePath = ".github/workflows/emberd-image.yml";
  const imageWorkflow = read(root, imagePath);
  if (!/^on:[ \t]*\r?\n {2}release:[ \t]*\r?\n {4}types:[ \t]*\[published\][ \t]*$/m.test(imageWorkflow)) {
    errors.push(`${imagePath}: emberd's image must be pushed when a release is published, and not before`);
  }
  if (/^ {2}(?:push|pull_request|pull_request_target|workflow_run|schedule):/m.test(imageWorkflow.slice(0, imageWorkflow.indexOf("\njobs:")))) {
    errors.push(`${imagePath}: emberd's image must be pushed when a release is published, and not before`);
  }
  for (const [name, body] of releaseJobs(imageWorkflow)) {
    for (const [pattern, what] of SIGNING_JOB_FORBIDDEN) {
      if (pattern.test(body)) {
        errors.push(`${imagePath}: ${name} can write to the registry, so it must not ${what}`);
      }
    }
  }
  const imageJob = releaseJobs(imageWorkflow).get("image") ?? "";
  if (
    !/--build-arg EMBERD_FROM=release\b/.test(imageJob) ||
    !/--build-context tarball=/.test(imageJob) ||
    !/sha256sum --check --strict/.test(imageJob)
  ) {
    errors.push(
      `${imagePath}: emberd's image must be made from the release's tarball, checked against its SHA-256, and not compiled`,
    );
  }
  // `docker push` stores each machine's image in Docker's own format, and a
  // manifest list of those cannot carry annotations: the join fails on them.
  const publishJob = releaseJobs(imageWorkflow).get("publish") ?? "";
  if (/--annotation\b/.test(publishJob) && !/oci-mediatypes=true/.test(imageJob)) {
    errors.push(
      `${imagePath}: the joined image cannot carry annotations while each machine's image is pushed in Docker's format`,
    );
  }

  const policyGate = signJob.indexOf("Re-verify release policy before secrets");
  const firstSecret = signJob.indexOf("secrets.");
  if (policyGate < 0 || firstSecret < 0 || policyGate > firstSecret) {
    errors.push(
      "the sign-publish policy gate must run before any secret-bearing step",
    );
  }

  if (errors.length) {
    throw new Error(
      `Release workflow policy failed:\n- ${errors.join("\n- ")}`,
    );
  }
  return actions;
}

export function verifySecurityEpoch({ root = scriptRoot } = {}) {
  const errors = [];
  const updaterSource = read(root, "src-tauri/src/commands/updater.rs");
  const workflow = read(root, ".github/workflows/release.yml");

  const rustMatch = updaterSource.match(
    /^\s*const CURRENT_SECURITY_EPOCH:\s*u64\s*=\s*(\d+)\s*;/m,
  );
  if (!rustMatch) {
    errors.push(
      "src-tauri/src/commands/updater.rs: CURRENT_SECURITY_EPOCH constant not found",
    );
  }

  const workflowMatches = [
    ...workflow.matchAll(/^\s*EMBER_UPDATE_SECURITY_EPOCH:\s*"(\d+)"\s*$/gm),
  ];
  if (workflowMatches.length !== 1) {
    errors.push(
      `release.yml: expected exactly one EMBER_UPDATE_SECURITY_EPOCH assignment, found ${workflowMatches.length}`,
    );
  }

  let epoch = null;
  if (rustMatch && workflowMatches.length === 1) {
    const rustEpoch = Number(rustMatch[1]);
    const workflowEpoch = Number(workflowMatches[0][1]);
    if (
      !Number.isSafeInteger(rustEpoch) ||
      rustEpoch < 1 ||
      !Number.isSafeInteger(workflowEpoch) ||
      workflowEpoch < 1
    ) {
      errors.push(
        `security epoch must be a positive safe integer (updater.rs=${rustMatch[1]}, release.yml=${workflowMatches[0][1]})`,
      );
    } else if (rustEpoch !== workflowEpoch) {
      errors.push(
        `security epoch mismatch: updater.rs CURRENT_SECURITY_EPOCH=${rustEpoch}, release.yml EMBER_UPDATE_SECURITY_EPOCH=${workflowEpoch}`,
      );
    } else {
      epoch = rustEpoch;
    }
  }

  if (errors.length) {
    throw new Error(
      `Release security epoch policy failed:\n- ${errors.join("\n- ")}`,
    );
  }
  return epoch;
}

const EMBER_DHT_SOURCE = "src-tauri/src/network/ember/dht/mod.rs";
const EMBER_DHT_VERSION_RE = /^\s*pub const EMBER_DHT_VERSION:\s*u8\s*=\s*(\d+)\s*;/m;

/** `EMBER_DHT_VERSION` as of a given release tag, or `null` if unreadable. */
function emberDhtVersionAtTag(root, tag) {
  let source;
  try {
    source = execFileSync("git", ["show", `v${tag}:${EMBER_DHT_SOURCE}`], {
      cwd: root,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
  } catch {
    // The file did not exist at that tag, or there is no git history here.
    return null;
  }
  const match = source.match(EMBER_DHT_VERSION_RE);
  return match ? Number(match[1]) : null;
}

/**
 * A bumped Ember DHT wire version has to be in the release notes.
 *
 * Nothing else connects the two. `docs/ember-dht.md` spells out the
 * consequence: incompatible peers fail cleanly but neither is told why, so a
 * node left on the old version just watches the network shrink as everyone
 * else updates, with nothing in the UI to explain it. The release notes are
 * the only place that can say so, and 1.5.5, 1.5.7 and 1.5.8 all set the
 * precedent by stating the wire version explicitly even when it did not move.
 *
 * Two things are deliberately *not* required here. Whether the section exists
 * at all is `release-notes.test.mjs`'s job, which is what runs at tag time —
 * notes for a freshly bumped version are legitimately unwritten for a while,
 * and failing on that would leave main red between a bump and its changelog.
 * And a repository with no older tag to read simply cannot be checked, which
 * is treated the same way `verifyVersionAdvanced` treats a tagless checkout —
 * except while a release is being cut, when a checkout that lacks the history
 * is an error rather than a skip.
 */
export function verifyEmberDhtVersion({
  root = scriptRoot,
  tag = null,
  requireTag = false,
} = {}) {
  const version = JSON.parse(read(root, "package.json")).version;
  const source = read(root, EMBER_DHT_SOURCE);
  const match = source.match(EMBER_DHT_VERSION_RE);
  if (!match) {
    throw new Error(
      `Release Ember DHT policy failed:\n- ${EMBER_DHT_SOURCE}: EMBER_DHT_VERSION constant not found`,
    );
  }
  const wireVersion = Number(match[1]);
  const skipped = { wireVersion, previousWireVersion: null, checked: false };

  const effectiveTag = tag ?? envReleaseTag();
  if (requireTag || (effectiveTag != null && effectiveTag === `v${version}`)) {
    requireReleaseHistory(root);
  }

  const previousTag = previousReleaseTag(root, version);
  if (!previousTag) return skipped;
  const previousWireVersion = emberDhtVersionAtTag(root, previousTag);
  if (previousWireVersion === null) return skipped;
  if (previousWireVersion === wireVersion) {
    return { wireVersion, previousWireVersion, checked: false };
  }

  const html = read(root, "docs/index.html");
  const articleId = `release-${version.split(".").join("-")}`;
  if (!new RegExp(`<article\\b[^>]*id="${articleId}"`, "i").test(html)) {
    return { wireVersion, previousWireVersion, checked: false };
  }

  // Both precedents put the statement in one bullet, so require one line to
  // carry the protocol name and the number rather than hoping two distant
  // mentions are about each other.
  const mentions = new RegExp(String.raw`\b(?:version\s+|v)${wireVersion}\b`, "i");
  const stated = extractReleaseNotes(html, version)
    .split("\n")
    .some((line) => /ember dht/i.test(line) && mentions.test(line));
  if (!stated) {
    throw new Error(
      `Release Ember DHT policy failed:\n- the Ember DHT wire version went from ${previousWireVersion} ` +
        `(v${previousTag}) to ${wireVersion}, but the ${version} notes in docs/index.html never say so; ` +
        `add a bullet naming "Ember DHT" and "version ${wireVersion}", as 1.5.8 did for the unchanged case`,
    );
  }
  return { wireVersion, previousWireVersion, checked: true };
}

export function verifyReleasePolicy(options = {}) {
  const version = verifyVersions(options);
  const { latestTag, checked: versionAdvanced } = verifyVersionAdvanced(options);
  const actions = verifyWorkflow(options);
  const securityEpoch = verifySecurityEpoch(options);
  const emberDht = verifyEmberDhtVersion(options);
  return {
    version,
    latestTag,
    versionAdvanced,
    actions,
    securityEpoch,
    emberDht,
  };
}

function parseArgs(argv) {
  let tag = null;
  let requireTag = false;
  for (let index = 0; index < argv.length; index += 1) {
    if (argv[index] === "--require-tag") {
      requireTag = true;
    } else if (argv[index] === "--tag") {
      tag = argv[index + 1] ?? null;
      index += 1;
    } else {
      throw new Error(`Unknown argument: ${argv[index]}`);
    }
  }
  return { tag, requireTag };
}

if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  try {
    const result = verifyReleasePolicy(parseArgs(process.argv.slice(2)));
    const against = !result.latestTag
      ? "no release tags to compare against"
      : result.versionAdvanced
        ? `ahead of v${result.latestTag}`
        : `release tag matches v${result.version}`;
    console.log(
      `release policy verified: version ${result.version} (${against}), security epoch ${result.securityEpoch}, ` +
        `Ember DHT wire version ${result.emberDht.wireVersion}${result.emberDht.checked ? " (bump documented)" : ""}, ` +
        `${result.actions} SHA-pinned action uses`,
    );
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
