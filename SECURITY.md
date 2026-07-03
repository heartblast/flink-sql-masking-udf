# Security Policy

## Scope and limitations

`flink-sql-masking-udf` is a **best-effort** library that helps reduce exposure of
sensitive data inside Flink SQL pipelines. It is **not** a complete personal-data
detection, data-loss-prevention (DLP), or privacy-compliance solution.

- **False positives** may occur (non-sensitive text masked).
- **False negatives** may occur (sensitive text not detected/masked).
- Account-number and long-numeric heuristics are especially prone to false
  positives because formats vary widely.

Before using this library in production, validate its behaviour against your
organisation's personal-data handling standards and your real data shapes.

이 프로젝트는 민감정보 보호를 보조하는 UDF이며 완전한 개인정보 탐지 솔루션이 아닙니다. 오탐과 미탐이
발생할 수 있으므로, 운영 적용 전 조직의 개인정보 처리 기준에 맞는 검증이 필요합니다.

## Operational security rules

- **Never test with real personal information.** Use dummy data only, as the unit
  tests do. 실제 개인정보로 테스트하지 마십시오.
- **Never hard-code the HMAC secret.** `hash_sensitive` reads its key from the job
  parameter `flink.masking.hmac.secret`. Supply it via a secret manager or secure
  environment injection. If no key is configured, `hash_sensitive` returns `NULL`
  by design rather than emitting an unkeyed hash.
- **Never log raw sensitive values.** The UDFs themselves never log input; ensure
  your surrounding pipeline (sinks, error handlers) does not re-introduce raw PII
  into logs or exception messages.
- **Fail safe.** On malformed input or internal error, functions fall back to the
  masked original or `null` — they do not surface the raw value.

## Reporting a vulnerability

If you discover a security vulnerability, or a case where this library exposes
sensitive data (for example a masking bypass or a leak in an error path):

1. **Do not** open a public issue containing real sensitive data or a working
   exploit payload built from real data.
2. Report privately via GitHub Security Advisories
   ("Report a vulnerability") on the repository, or by contacting the maintainer.
3. Include a **dummy-data** reproduction, the affected version, and the expected vs.
   actual masking behaviour.

We aim to acknowledge reports promptly and to address confirmed issues in a
subsequent release, credited unless you prefer otherwise.

## Supported versions

This project is pre-1.0 (`0.1.0-SNAPSHOT`); only the latest version receives fixes.
