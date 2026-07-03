-- ============================================================================
-- Sample usage of the Flink SQL masking UDFs.
-- All literal values below are DUMMY data. Never test with real personal data.
-- Assumes the functions were registered via sql/register-functions.sql.
-- ============================================================================

-- 1. Mask selected fields while reading a raw log stream.
SELECT
    event_time,
    mask_ip(source_ip)      AS source_ip_masked,
    mask_sensitive(message) AS message_masked
FROM raw_log;

-- 2. Normalize a raw log topic into a masked sink (e.g. another Kafka topic
--    or an Elasticsearch SIEM index).
INSERT INTO normalized_log
SELECT
    doc_id,
    event_time,
    mask_ip(source_ip)           AS source_ip_masked,
    mask_sensitive(request_uri)  AS request_uri_masked,
    mask_sensitive(request_body) AS request_body_masked,
    mask_sensitive(message)      AS message_masked
FROM raw_log;

-- 3. Quick smoke test of every single-type function (dummy literals).
SELECT
    mask_rrn('900101-*******')        AS rrn_masked,        -- ******-*******
    mask_mobile('010-1234-5678')      AS mobile_masked,     -- 010-****-5678
    mask_email('hong@example.com')    AS email_masked,      -- ho****@example.com
    mask_card_no('1234-5678-9012-3456') AS card_masked,     -- 1234-****-****-3456
    mask_account_no('1234567890123')  AS account_masked,    -- 123*******123
    mask_ip('192.168.10.123')         AS ip_masked;         -- 192.168.10.xxx

-- 4. Pseudonymize an identifier with a keyed hash instead of masking.
--    Requires: SET 'pipeline.global-job-parameters' = 'flink.masking.hmac.secret:CHANGE_ME';
SELECT
    hash_sensitive(user_id) AS user_pseudonym
FROM raw_log;
