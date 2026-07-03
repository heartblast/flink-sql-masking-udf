# flink-sql-masking-udf

Flink SQL Masking UDF is a lightweight Java UDF library for Apache Flink SQL that
masks sensitive information such as resident registration numbers, mobile phone
numbers, email addresses, card numbers, account numbers, and IP addresses in
streaming log pipelines.

**flink-sql-masking-udf** 는 Apache Flink SQL 처리 단계에서 웹로그·애플리케이션 로그·요청
파라미터·메시지 본문 등에 포함될 수 있는 민감정보(주민등록번호, 휴대전화번호, 이메일, 카드번호,
계좌번호, IP 등)를 마스킹하기 위한 경량 Java UDF 라이브러리입니다. 순수 문자열 처리 함수이며 외부
파일·네트워크·DB에 의존하지 않습니다.

```
Kafka Raw Log Topic
  → Flink SQL
  → Sensitive Masking UDF
  → Normalized Kafka Topic 또는 Elasticsearch SIEM Index
```

> [!WARNING]
> Do not test this library with real personal information.
> This project helps reduce exposure of sensitive data, but it is not a complete
> data loss prevention or privacy compliance solution.
> False positives and false negatives may occur.
>
> 실제 개인정보로 테스트하지 마십시오. 이 프로젝트는 민감정보 노출을 줄이기 위한 보조 수단이며,
> 완전한 개인정보 탐지 또는 컴플라이언스 솔루션이 아닙니다. 오탐과 미탐이 발생할 수 있으므로 운영
> 적용 전 조직의 보안 기준에 맞게 검증해야 합니다.

## Requirements

| Item  | Version |
| ----- | ------- |
| Apache Flink | 1.20.4 |
| Java  | 17 |
| Build | Maven 3.8+ |
| Test  | JUnit 5 |

## Features

- 8 Flink SQL `ScalarFunction` UDFs for common Korean/PII sensitive types.
- A combined `mask_sensitive` function that masks many types in one free-text field
  (log line, JSON body, URL query string).
- HMAC-SHA256 pseudonymization (`hash_sensitive`) that never stores raw values.
- Pure string processing: no external file/network/DB dependency.
- Pre-compiled, backtracking-safe regular expressions; stateless & thread-safe.
- Null-safe / empty-safe; never logs the raw input.

## Supported masking types

| SQL function      | Java class              | Purpose |
| ----------------- | ----------------------- | ------- |
| `mask_rrn`        | `MaskRrnFunction`       | Resident / foreigner registration number |
| `mask_mobile`     | `MaskMobileFunction`    | Mobile phone number |
| `mask_email`      | `MaskEmailFunction`     | Email address |
| `mask_card_no`    | `MaskCardNoFunction`    | Card number |
| `mask_account_no` | `MaskAccountNoFunction` | Bank account-number candidate |
| `mask_ip`         | `MaskIpFunction`        | IPv4 address |
| `mask_sensitive`  | `MaskSensitiveFunction` | All of the above in one call |
| `hash_sensitive`  | `HashSensitiveFunction` | HMAC-SHA256 pseudonym |

Fully-qualified class names live under `io.github.heartblast.flink.masking.udf`.

## Masking policy

| Type    | Rule | Example input | Example output |
| ------- | ---- | ------------- | -------------- |
| RRN     | Mask all 13 digits, keep separators | `900101-1234567` | `******-*******` |
| Mobile  | Mask middle, keep prefix + last 4 | `010-1234-5678` | `010-****-5678` |
| Email   | Keep first 1–2 local chars + domain | `hong@example.com` | `ho****@example.com` |
| Card    | Keep first 4 + last 4 | `1234-5678-9012-3456` | `1234-****-****-3456` |
| Account | Keep first 3 + last 3 | `1234567890123` | `123*******123` |
| IPv4    | Mask last octet | `192.168.10.123` | `192.168.10.xxx` |

Every masker returns `null` for `null` input and `""` for empty input, and leaves
text without a matching pattern unchanged. The example outputs above are asserted
by the JUnit tests, so README and tests stay in sync.

## Build

```bash
mvn clean test        # run unit tests only
mvn clean verify      # tests + full verify (used by CI)
mvn clean package     # produce the distribution JAR
```

The distribution JAR is written to:

```
target/flink-sql-masking-udf-0.1.0-SNAPSHOT.jar
```

Flink dependencies are declared with `provided` scope, so the JAR contains **only**
the masking classes and will not conflict with the Flink runtime on the cluster.

Convenience scripts:

```bash
scripts/build.sh          # mvn clean verify + locate the JAR
scripts/deploy.sh         # build, then copy the JAR to $UDF_DIR (default /data/stream/flink/udf)
```

```powershell
powershell -File scripts/deploy.ps1        # Windows equivalent (see -RemoteHost / -UdfDir)
```

## Test

```bash
mvn test                                   # all tests
mvn -Dtest=MaskEmailFunctionTest test      # a single test class
mvn -Dtest=MaskEmailFunctionTest#basic test # a single test method
```

## Deploy the JAR

The JAR is a thin JAR, so it does not need to be placed in Flink's `lib/`. Put it in
a dedicated directory (e.g. `/data/stream/flink/udf`) and reference it from SQL.

```bash
# local host
UDF_DIR=/data/stream/flink/udf scripts/deploy.sh

# remote Flink host over SSH/SCP
REMOTE_HOST=flink@10.0.0.5 UDF_DIR=/data/stream/flink/udf scripts/deploy.sh
```

## Register the functions (SQL Client / SQL Gateway)

Run [`sql/register-functions.sql`](sql/register-functions.sql) after adjusting the
JAR path. Two registration styles are supported.

**Style A — `ADD JAR` + `CREATE ... LANGUAGE JAVA`:**

```sql
ADD JAR 'file:///data/stream/flink/udf/flink-sql-masking-udf-0.1.0-SNAPSHOT.jar';

CREATE TEMPORARY SYSTEM FUNCTION mask_sensitive
AS 'io.github.heartblast.flink.masking.udf.MaskSensitiveFunction'
LANGUAGE JAVA;
```

**Style B — `USING JAR` (self-contained per function):**

```sql
CREATE TEMPORARY SYSTEM FUNCTION mask_sensitive
AS 'io.github.heartblast.flink.masking.udf.MaskSensitiveFunction'
LANGUAGE JAVA
USING JAR 'file:///data/stream/flink/udf/flink-sql-masking-udf-0.1.0-SNAPSHOT.jar';
```

> This project registers functions with `CREATE TEMPORARY SYSTEM FUNCTION`, so no
> `META-INF/services/org.apache.flink.table.factories.Factory` file is shipped. Add
> one only if you later switch to factory-based discovery.

## Per-function SQL examples

```sql
SELECT
    mask_rrn('900101-1234567')          AS rrn_masked,      -- ******-*******
    mask_mobile('010-1234-5678')        AS mobile_masked,   -- 010-****-5678
    mask_email('hong@example.com')      AS email_masked,    -- ho****@example.com
    mask_card_no('1234-5678-9012-3456') AS card_masked,     -- 1234-****-****-3456
    mask_account_no('1234567890123')    AS account_masked,  -- 123*******123
    mask_ip('192.168.10.123')           AS ip_masked;       -- 192.168.10.xxx
```

See [`sql/sample-usage.sql`](sql/sample-usage.sql) for more.

## Kafka → Flink SQL → Elasticsearch example

```sql
-- Source: raw logs from Kafka
CREATE TABLE raw_log (
    doc_id       STRING,
    event_time   TIMESTAMP(3),
    source_ip    STRING,
    request_uri  STRING,
    request_body STRING,
    message      STRING
) WITH (
    'connector' = 'kafka',
    'topic'     = 'raw-log',
    'properties.bootstrap.servers' = 'kafka:9092',
    'format'    = 'json',
    'scan.startup.mode' = 'latest-offset'
);

-- Sink: masked docs into Elasticsearch (SIEM index)
CREATE TABLE normalized_log (
    doc_id              STRING,
    event_time          TIMESTAMP(3),
    source_ip_masked    STRING,
    request_uri_masked  STRING,
    request_body_masked STRING,
    message_masked      STRING
) WITH (
    'connector' = 'elasticsearch-7',
    'hosts'     = 'http://elasticsearch:9200',
    'index'     = 'siem-normalized-log'
);

INSERT INTO normalized_log
SELECT
    doc_id,
    event_time,
    mask_ip(source_ip)           AS source_ip_masked,
    mask_sensitive(request_uri)  AS request_uri_masked,
    mask_sensitive(request_body) AS request_body_masked,
    mask_sensitive(message)      AS message_masked
FROM raw_log;
```

## HMAC pseudonymization (`hash_sensitive`)

`hash_sensitive` produces a stable HMAC-SHA256 token so the same identifier maps to
the same value (useful for counting repeat access) without storing the raw data.

**Secret key configuration.** The key is read from the job parameter:

```
flink.masking.hmac.secret
```

In the SQL Client / SQL Gateway:

```sql
SET 'pipeline.global-job-parameters' = 'flink.masking.hmac.secret:CHANGE_ME';
```

Or when submitting a job:

```bash
flink run -Dpipeline.global-job-parameters=flink.masking.hmac.secret=CHANGE_ME ...
```

**No-key policy.** If no secret is configured, `hash_sensitive` returns `NULL`
rather than emitting an unkeyed (guessable) hash of PII. Configure a strong secret
via a secrets manager or environment injection — never hard-code it (see
[SECURITY.md](SECURITY.md)).

## Security notes

- Do **not** test with real personal data; use dummy values only (as the tests do).
- Never hard-code the HMAC secret; supply it through job parameters / a secret store.
- The UDFs never log their raw input, and mask/hash failures fall back safely
  (masked-original or `null`) instead of leaking the source value.
- Masking reduces exposure but is **not** a complete DLP / compliance solution.

## False positives and false negatives

- **Account numbers** vary greatly by bank; any 10–14 digit run may be masked
  (higher false-positive rate). Review before enabling broadly.
- **Card numbers**: Luhn checksum enforcement is **off by default**
  (`MaskingPolicy.CARD_REQUIRE_LUHN = false`) because masking a false positive is
  harmless, whereas requiring Luhn could let a malformed real card leak. A Luhn
  helper is available for stricter callers.
- **RRN** uses a light birth-date sanity check (month 01–12, day 01–31) to reduce
  false positives without hurting streaming throughput.
- **IPv6 is not supported** in this version (IPv4 only) — see TODO.
- In `mask_sensitive`, RRN and card are masked before the shorter numeric patterns
  so a 13-digit RRN is not misclassified as a card, etc.

## Performance considerations

- All regexes are pre-compiled as `static final` and avoid catastrophic
  backtracking, so per-record cost is bounded.
- UDFs are stateless and thread-safe; `hash_sensitive` creates a `Mac` per call
  (which is not thread-safe) and caches only the immutable key.

## GitHub Release

```bash
mvn clean verify
git tag v0.1.0
git push origin v0.1.0
```

Then create a Release on GitHub for the tag and attach the built JAR:

```
target/flink-sql-masking-udf-0.1.0-SNAPSHOT.jar
```

> A tag-triggered workflow that builds and attaches the release artifact
> automatically is a planned improvement (see TODO); for now CI only runs on
> push/PR to `main`.

## TODO / future improvements

- Tag-push GitHub Actions workflow to publish the release JAR automatically.
- IPv6 masking support in `mask_ip` / `mask_sensitive`.
- Configurable policy (keep-length, mask char) via job parameters.
- Optional Luhn-strict card mode surfaced as a function argument.
- Additional locales / identifier types.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

Copyright 2026 Seokbong Ha
