import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const rustRoot = join(resolve(dirname(fileURLToPath(import.meta.url)), ".."), "src-tauri", "src");

/**
 * Lines that read a Library row's `shared`, the choice made for the file, by
 * file. Whether a file is offered to anyone is `FileInfo::is_offered`, which
 * also knows the types the user never shares (`sharing::never_shared`): code
 * that offers, lists, serves or publishes and reads `shared` instead gives
 * those files away.
 *
 * Add a line here only if it keeps, restores or compares the choice.
 */
const READS_THE_CHOICE = {
  "commands/feeds.rs": [
    ".is_some_and(|file| file.friends_only || (!file.shared && self.denied.is_by_file()))",
    "index.get_by_hash(ed2k).is_some_and(|file| file.shared && !file.is_offered())",
  ],
  // After those of a type never shared are filtered out.
  "commands/share_browser.rs": [".map(|file| (file.path.as_str(), file.shared)),"],
  "network/command.rs": [
    "f.shared,",
    "if f.shared {",
    "drifted.sort_by_key(|(_, f)| !f.shared);",
    ".filter(|f| f.shared)",
  ],
  "network/event_loop/download_event.rs": [
    "shared |= index.get_by_path(&p).is_some_and(|row| row.shared);",
    "(completed_friends_only && !row.friends_only) || (!row_shared && row.shared)",
    "row.shared &= row_shared;",
  ],
  // Sets of hashes in a field called `shared`, not rows.
  "network/event_loop/known_met_save_tick.rs": [
    "ShareScope::Shared => &mut lifts.shared,",
    "ShareScope::Shared => unsettled.shared.contains(hash),",
  ],
  "network/publishing.rs": [
    ".filter(|f| f.shared && parse_ed2k_hash16(&f.hash).is_some_and(|hash| hashes.contains(&hash)))",
  ],
  "search/index.rs": [
    "completed.shared = pending.shared && completed.shared;",
    "if is_target && file.shared != shared {",
    "file.shared = shared;",
    "&& file.shared != shared",
    "file.shared = shared;",
    "&& file.shared != shared",
    "file.shared = shared;",
    "if file.shared == shared && keys.contains(&normalize_path_key(&file.path)) {",
    "file.shared = !shared;",
    "file.shared = existing.shared && file.shared;",
    "file.shared = existing.shared;",
  ],
};

function rustFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return rustFiles(path);
    return entry.name.endsWith(".rs") ? [path] : [];
  });
}

/** The lines of `file` outside its tests and comments that read `.shared`. */
function sharedReads(file) {
  let text = readFileSync(file, "utf8");
  const tests = text.search(/^#\[cfg\(test\)\]\r?\n(?:#\[.*\]\r?\n)*mod /m);
  if (tests >= 0) text = text.slice(0, tests);
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => !line.startsWith("//") && /\.shared\b(?!\()/.test(line));
}

test("what is offered goes by is_offered, not by the choice for the file", () => {
  const found = {};
  const files = [
    ...rustFiles(join(rustRoot, "network")),
    join(rustRoot, "search", "index.rs"),
    join(rustRoot, "commands", "feeds.rs"),
    join(rustRoot, "commands", "share_browser.rs"),
  ];
  for (const file of files) {
    const reads = sharedReads(file);
    if (reads.length > 0) found[file.slice(rustRoot.length + 1).replaceAll("\\", "/")] = reads;
  }
  assert.deepEqual(found, READS_THE_CHOICE);
});
