# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Purpose

A sensitive-data masking UDF library for **Apache Flink 1.20.4** Flink SQL. It masks
PII (resident registration numbers, mobile numbers, emails, card numbers, account
numbers, IPv4) in Kafka → Flink SQL → Elasticsearch/Kafka log pipelines, and can
pseudonymize identifiers with a keyed HMAC. All UDFs are pure string functions with
no external file/network/DB dependency.

## Technical Stack

- Java 17 · Apache Flink 1.20.4 (Table/SQL `ScalarFunction`) · Maven · JUnit 5 · GitHub Actions

## Commands

```bash
mvn clean test                               # run all unit tests
mvn -Dtest=MaskEmailFunctionTest test        # single test class
mvn -Dtest=MaskEmailFunctionTest#basic test  # single test method
mvn clean verify                             # what CI runs
mvn clean package                            # build target/flink-sql-masking-udf-0.1.0-SNAPSHOT.jar
scripts/build.sh                             # build + locate JAR (bash)
scripts/deploy.sh                            # build + copy JAR to $UDF_DIR (bash; REMOTE_HOST for scp)
powershell -File scripts/deploy.ps1          # Windows deploy (-RemoteHost / -UdfDir / -SkipBuild)
```

## Architecture

The masking logic is centralized so every UDF is a thin adapter — this is the key
thing to understand before editing:

- `SensitiveMasker` — the engine. One static method per type (`maskRrn`, `maskMobile`,
  `maskEmail`, `maskCardNo`, `maskAccountNo`, `maskIp`) plus `maskAll`. **All rules
  live here.** Each UDF's `eval` just delegates.
- `MaskingPatterns` — all `static final Pattern` regexes (compiled once).
- `MaskingUtils` — mechanics: `prescan`/`looseRun`/`hasAt`/`hasMobilePrefix`/`dotQuads`,
  `appendMaskedDigits` (offset sink used by the maskers), `maskDigits(keepStart, keepEnd)`,
  `maskAllDigits`, `isLuhnValid`, `countDigits`, `isEmailLocalChar`.

**Hot-path structure (read before editing a masker or a pattern):** each type has a
public `maskX` that checks `null`/empty and then a `MaskingUtils.prescan` gate, plus a
package-private `maskXUnchecked` core. `maskAll` runs the pre-scan **once** and calls the
cores directly. The cores splice by offset (`sb.append(input, from, to)`) instead of
`Matcher.appendReplacement`, and return the input unchanged when `find()` fails.

**`prescan` gates are a necessary condition for each pattern, so they are coupled to
`MaskingPatterns` and `MaskingPolicy`.** Widen a pattern without widening the gate and
masking silently stops firing while every output test still passes. `maskAll` computes its
gates from the original input and relies on every stage being monotone in those signals —
the argument, including why `EMAIL_MASK` must stay a non-empty barrier free of digits,
`.` and `@`, is in `maskAll`'s javadoc. `MaskingGatePropertyTest` checks the coupling
mechanically; `SensitiveMaskerDifferentialTest` and `PatternSpanEquivalenceTest` compare
against the frozen `ReferenceMasker`/`ReferencePatterns` oracle in test scope.
- `MaskingPolicy` — tunable constants (mask char, keep-lengths, `CARD_REQUIRE_LUHN`,
  `HMAC_SECRET_PARAM`).
- `udf/*Function` — 8 `ScalarFunction` classes; SQL names in `sql/register-functions.sql`.

**`mask_sensitive` ordering matters:** `maskAll` applies RRN → card → mobile → email
→ account → IPv4. RRN/card (longest digit runs) go first so their digits become `*`
and cannot be re-matched by the shorter numeric patterns. Preserve this order.

**`hash_sensitive` key loading:** `HashSensitiveFunction.open(FunctionContext)` reads
`flink.masking.hmac.secret`. A package-private `HashSensitiveFunction(String)`
constructor exists **only for tests** (injects the key without a FunctionContext).
No key → `eval` returns `null` (never an unkeyed hash).

## Coding Rules

- Every UDF extends `org.apache.flink.table.functions.ScalarFunction`, is a `public`
  top-level class with a usable no-arg constructor, and exposes `public String eval(String input)`.
- Add new masking logic to `SensitiveMasker` / `MaskingUtils`, not into UDF classes.
- `null` input → return `null`; empty input → return `""`; text with no match →
  return unchanged.
- Compile regexes once as `static final` in `MaskingPatterns`; avoid catastrophic
  backtracking (no nested unbounded quantifiers).
- Keep classes stateless and thread-safe. Do not change Flink dependency scopes
  (`provided`) — bundling Flink would break the cluster classloader.

## Security Rules

- Never log raw sensitive input. On error, fall back to masked-original or `null`;
  never surface the raw value in an exception/message.
- Never hard-code the HMAC secret; it comes from the job parameter only.
- Use dummy data only in tests, comments, and README.
- Be conservative for format mismatches (leave unchanged rather than mangle).

## Testing Rules

- Each UDF has a JUnit 5 test covering: normal match, no-match passthrough, `null`,
  empty string, multi-type / embedded (JSON, URL query), false-positive guard,
  and (where relevant) long input.
- Dummy values only.

## Change Rules (keep these in sync)

- SQL class names in `sql/register-functions.sql` must match the Java class FQNs.
- README example outputs must equal the JUnit expected values (they are asserted).
- If you add a "return original on failure" path for safety, comment **why**.
- CI (`mvn -B clean verify`) must pass.
