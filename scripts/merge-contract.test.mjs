import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

/**
 * The search-result merge contract is implemented twice: `src/lib/stores/search.ts`
 * merges streamed batches per tab, `src-tauri/src/search/merge.rs` merges the
 * lists it emits. Several rules have to agree between them — the dedup key, the
 * origin-label combination, the plausibility ceiling and address cap on
 * peer-reported source counts, which Ember content digest a merged row keeps, and
 * the fields resolved by keeping the first non-empty value — and until this test
 * existed only a code comment ("matching MAX_PLAUSIBLE_SOURCES in merge.rs") held
 * them together. `file_type`, `rating` and `comment` show why that was not
 * enough: they resolved in opposite directions on the two sides for a long time.
 *
 * `fixtures/merge-contract.json` is the shared source of truth; the `#[cfg(test)]`
 * fixture tests in merge.rs read the same file. A divergence now fails on
 * whichever side moved.
 */
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const storePath = join(root, "src", "lib", "stores", "search.ts");
const store = readFileSync(storePath, "utf8");
const rustMergePath = join(root, "src-tauri", "src", "search", "merge.rs");
const fixture = JSON.parse(
  readFileSync(join(root, "scripts", "fixtures", "merge-contract.json"), "utf8"),
);

/**
 * Lift one function body verbatim out of `search.ts`.
 *
 * The store is a Svelte-app module (`$lib`/`$app` imports, TypeScript), so a
 * plain `node --test` process cannot import it and there is no bundler on this
 * path. Both rule functions are pure and their only TypeScript is the
 * signature, so running the extracted body exercises the shipped rule rather
 * than a second copy of it. The functions are closed over nothing, which is
 * why this works — keep them that way.
 *
 * A rename, or a reformat of the signature, fails here loudly. That is the
 * intended outcome: the contract moved and both sides need re-checking.
 */
function bodyFromStore(signature) {
  const start = store.indexOf(signature);
  if (start === -1) {
    throw new Error(
      `could not find \`${signature}\` in src/lib/stores/search.ts — if the rule was renamed or moved, update this test`,
    );
  }
  const bodyStart = start + signature.length;
  // Terminated by the closing brace in column 0; nothing inside these bodies
  // is unindented.
  const end = store.indexOf("\n}\n", bodyStart);
  if (end === -1) throw new Error(`unterminated body for \`${signature}\``);
  return store.slice(bodyStart, end);
}

function ruleFromStore(signature, ...params) {
  return new Function(...params, bodyFromStore(signature));
}

const resultKey = ruleFromStore(
  "function resultKey(result: SearchResult): string {",
  "result",
);
const combineOrigin = ruleFromStore(
  "function combineOrigin(a: string, b: string): string {",
  "a",
  "b",
);
const pickEmberDigest = ruleFromStore(
  "function pickEmberDigest(existingDigest: string, existingOrigin: string, incomingDigest: string): string {",
  "existingDigest",
  "existingOrigin",
  "incomingDigest",
);
const mergeResultBody = bodyFromStore(
  "function mergeResult(existing: SearchResult, incoming: SearchResult): SearchResult {",
);
const takesIncomingSpamSignals = ruleFromStore(
  "function takesIncomingSpamSignals(existingIsSpam: boolean, existingRating: number, incomingIsSpam: boolean, incomingRating: number): boolean {",
  "existingIsSpam",
  "existingRating",
  "incomingIsSpam",
  "incomingRating",
);

const declaredCeiling = /const MAX_PLAUSIBLE_SOURCES = ([0-9_]+);/.exec(store);

test("resultKey derives the key the Rust side derives", () => {
  for (const testCase of fixture.result_key_cases) {
    assert.equal(resultKey({ file: testCase.file }), testCase.key, testCase.name);
  }
});

test("combineOrigin agrees with the shared origin table", () => {
  for (const testCase of fixture.combine_origin_cases) {
    assert.equal(
      combineOrigin(testCase.a, testCase.b),
      testCase.combined,
      `combineOrigin(${JSON.stringify(testCase.a)}, ${JSON.stringify(testCase.b)})`,
    );
  }
});

test("pickEmberDigest chooses the digest the Rust side chooses", () => {
  // The digest a download enforces at completion, so a divergence here is a
  // verification failure rather than a display bug.
  for (const testCase of fixture.ember_digest_cases) {
    assert.equal(
      pickEmberDigest(
        testCase.existing_digest,
        testCase.existing_origin,
        testCase.incoming_digest,
      ),
      testCase.chosen,
      testCase.name,
    );
  }
});

test("both sides keep the spam explanation that matches the surviving verdict", () => {
  // `spam_rating` merges with max and `is_spam` with OR, so the reason lists
  // have to follow the verdict that survived. The store used to adopt the
  // incoming pair whenever the incoming row was flagged, ignoring the score,
  // which left rows showing a high score above a weak explanation — and nothing
  // caught it, because this rule was in neither side's list of deliberate
  // divergences and in no fixture.
  for (const testCase of fixture.spam_signal_cases) {
    assert.equal(
      takesIncomingSpamSignals(
        testCase.existing_is_spam,
        testCase.existing_rating,
        testCase.incoming_is_spam,
        testCase.incoming_rating,
      ),
      testCase.takes_incoming,
      testCase.name,
    );
  }
});

test("the source-count ceiling matches the fixture and clamps like Rust", () => {
  assert.ok(
    declaredCeiling,
    "MAX_PLAUSIBLE_SOURCES is no longer declared as a literal in src/lib/stores/search.ts",
  );
  const ceiling = Number(declaredCeiling[1].replaceAll("_", ""));
  assert.equal(
    ceiling,
    fixture.max_plausible_sources,
    "the frontend ceiling drifted from the shared contract (u16::MAX on the ed2k wire)",
  );
  for (const testCase of fixture.clamp_source_count_cases) {
    assert.equal(
      Math.min(testCase.count, ceiling),
      testCase.clamped,
      `clamp(${testCase.count})`,
    );
  }
});

test("mergeResult still holds both peer-reported counts to the ceiling", () => {
  // `availability` and `file.complete_sources` arrive straight off the wire, so
  // dropping either clamp is the regression the ceiling exists to prevent —
  // and a dropped clamp is invisible to the pure-rule checks above.
  const clamped = mergeResultBody.match(/MAX_PLAUSIBLE_SOURCES/g) ?? [];
  assert.equal(
    clamped.length,
    2,
    "expected mergeResult to clamp exactly `availability` and `file.complete_sources`",
  );
});

test("both sides keep the FIRST non-empty value for the shared fields", () => {
  // These are inline expressions in an object literal on one side and `if`
  // guards on the other, so neither can be lifted and run. Asserting the shape
  // is what is available, and it is enough to catch the failure that happened:
  // `incoming.file_type || existing.file_type` reads almost identically to the
  // correct form while meaning the opposite.
  const rust = readFileSync(rustMergePath, "utf8");
  for (const field of fixture.first_non_empty_fields.fields) {
    const optional = field === "rating" || field === "comment";
    const tsWanted = optional
      ? `${field}: existing.${field} ?? incoming.${field},`
      : new RegExp(
          String.raw`\b${field}:\s*existing\.(?:file\.)?${field}\s*\|\|\s*incoming\.(?:file\.)?${field}\b`,
        );
    if (typeof tsWanted === "string") {
      assert.ok(
        mergeResultBody.includes(tsWanted),
        `mergeResult must keep the existing ${field}: expected \`${tsWanted}\``,
      );
    } else {
      assert.match(
        mergeResultBody,
        tsWanted,
        `mergeResult must keep the existing ${field}, not the incoming one`,
      );
    }

    // The Rust side writes it as a guard: only assign when what we hold is empty.
    const rustGuard = new RegExp(
      String.raw`if existing\.(?:file\.)?${field}\.is_(?:empty|none)\(\)`,
    );
    assert.match(
      rust,
      rustGuard,
      `merge.rs must only fill ${field} when the existing value is absent`,
    );
  }
});

test("the Rust side derives its ceiling from the same wire limit", () => {
  // Cheap cross-check so a divergence is visible to `npm test` too: the Rust
  // fixture tests only run under `cargo test`.
  const rust = readFileSync(rustMergePath, "utf8");
  assert.match(
    rust,
    /const MAX_PLAUSIBLE_SOURCES: u32 = u16::MAX as u32;/,
    "src-tauri/src/search/merge.rs no longer derives MAX_PLAUSIBLE_SOURCES from u16::MAX",
  );
  assert.equal(
    fixture.max_plausible_sources,
    0xffff,
    "the fixture ceiling must stay u16::MAX",
  );
});

test("the source-address cap matches the fixture on both sides", () => {
  // Unlike MAX_PLAUSIBLE_SOURCES, this number is not fixed by the wire format
  // — it is a tuning choice, so the fixture holds it and neither
  // implementation is allowed its own copy.
  const rust = readFileSync(rustMergePath, "utf8");
  const rustDeclared = rust.match(/const MAX_SOURCE_ADDRS: usize = (\d+);/);
  assert.ok(
    rustDeclared,
    "src-tauri/src/search/merge.rs no longer declares MAX_SOURCE_ADDRS",
  );
  assert.equal(Number(rustDeclared[1]), fixture.max_source_addrs);
  const declared = store.match(/const MAX_SOURCE_ADDRS = (\d+)/);
  assert.ok(declared, "MAX_SOURCE_ADDRS is no longer declared in src/lib/stores/search.ts");
  assert.equal(Number(declared[1]), fixture.max_source_addrs);
});

test("both sides keep the same number of a file's other names", () => {
  const rust = readFileSync(rustMergePath, "utf8").match(/pub const MAX_OTHER_NAMES: usize = (\d+);/);
  const declared = store.match(/const MAX_OTHER_NAMES = (\d+)/);
  assert.ok(rust && declared, "MAX_OTHER_NAMES is no longer declared on both sides");
  assert.equal(Number(rust[1]), fixture.max_other_names);
  assert.equal(Number(declared[1]), fixture.max_other_names);
});

test("the source-address cap stays within what a download will accept", () => {
  // The cap exists to bound a payload, so it must not sit above the point
  // where the addresses stop being usable: `start_download` truncates the
  // frontend's extras at MAX_EXTRA_SOURCES_IPC. Anything past that is merged,
  // held for up to 15,000 rows per tab and serialised on every
  // `search-results` batch, only to be discarded on arrival.
  const ipcPath = join(root, "src-tauri", "src", "commands", "transfers.rs");
  const ipcCap = readFileSync(ipcPath, "utf8").match(
    /const MAX_EXTRA_SOURCES_IPC: usize = ([\d_]+);/,
  );
  assert.ok(ipcCap, "MAX_EXTRA_SOURCES_IPC is no longer declared in commands/transfers.rs");
  assert.ok(
    fixture.max_source_addrs <= Number(ipcCap[1].replaceAll("_", "")),
    `max_source_addrs (${fixture.max_source_addrs}) exceeds MAX_EXTRA_SOURCES_IPC (${ipcCap[1]})`,
  );
});

test("the fixture actually carries cases", () => {
  // Guards the loader itself: an empty or renamed section would make every
  // check above pass by iterating nothing.
  assert.ok(fixture.result_key_cases.length >= 5, "too few resultKey cases");
  assert.ok(fixture.combine_origin_cases.length >= 8, "too few combineOrigin cases");
  assert.ok(fixture.ember_digest_cases.length >= 6, "too few ember digest cases");
  assert.ok(
    fixture.clamp_source_count_cases.length >= 4,
    "too few source-count clamp cases",
  );
  assert.ok(fixture.spam_signal_cases.length >= 6, "too few spam-signal cases");
});
