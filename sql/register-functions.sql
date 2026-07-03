-- ============================================================================
-- Register Flink SQL masking UDFs.
-- Adjust the JAR path for your Flink environment before running.
-- Target: Apache Flink 1.20.4, Flink SQL Client / SQL Gateway.
-- ============================================================================

-- Make the UDF JAR available to the session classloader.
ADD JAR 'file:///data/stream/flink/udf/flink-sql-masking-udf-0.1.0-SNAPSHOT.jar';

CREATE TEMPORARY SYSTEM FUNCTION mask_rrn
AS 'io.github.heartblast.flink.masking.udf.MaskRrnFunction'
LANGUAGE JAVA;

CREATE TEMPORARY SYSTEM FUNCTION mask_mobile
AS 'io.github.heartblast.flink.masking.udf.MaskMobileFunction'
LANGUAGE JAVA;

CREATE TEMPORARY SYSTEM FUNCTION mask_email
AS 'io.github.heartblast.flink.masking.udf.MaskEmailFunction'
LANGUAGE JAVA;

CREATE TEMPORARY SYSTEM FUNCTION mask_card_no
AS 'io.github.heartblast.flink.masking.udf.MaskCardNoFunction'
LANGUAGE JAVA;

CREATE TEMPORARY SYSTEM FUNCTION mask_account_no
AS 'io.github.heartblast.flink.masking.udf.MaskAccountNoFunction'
LANGUAGE JAVA;

CREATE TEMPORARY SYSTEM FUNCTION mask_ip
AS 'io.github.heartblast.flink.masking.udf.MaskIpFunction'
LANGUAGE JAVA;

CREATE TEMPORARY SYSTEM FUNCTION mask_sensitive
AS 'io.github.heartblast.flink.masking.udf.MaskSensitiveFunction'
LANGUAGE JAVA;

-- hash_sensitive requires an HMAC secret. Provide it via job parameters, e.g.:
--   SET 'pipeline.global-job-parameters' = 'flink.masking.hmac.secret:CHANGE_ME';
-- If no secret is configured, hash_sensitive returns NULL by design.
CREATE TEMPORARY SYSTEM FUNCTION hash_sensitive
AS 'io.github.heartblast.flink.masking.udf.HashSensitiveFunction'
LANGUAGE JAVA;
