-- Non-destructive PostgreSQL regression: prove a revoked key's timestamp cannot be rewritten.
-- The synthetic row and its revocation are rolled back at the end of this file.
BEGIN;

DO $verify$
DECLARE
  test_id uuid := gen_random_uuid();
  test_key_id text := 'trustmesh-rollback-test-' || gen_random_uuid()::text;
  org_id uuid;
  user_id uuid;
  revoked_time timestamptz := now();
  trigger_message text;
BEGIN
  SELECT id INTO STRICT org_id FROM organizations ORDER BY created_at LIMIT 1;
  SELECT id INTO STRICT user_id FROM users ORDER BY created_at LIMIT 1;

  INSERT INTO organization_signing_keys (
    id, organization_id, key_id, algorithm, public_key, display_name, status,
    registered_by_user_id, created_at, proof_of_possession_verified_at, revoked_at
  ) VALUES (
    test_id, org_id, test_key_id, 'Ed25519', repeat('a', 64),
    'Rollback trigger verification', 'active', user_id, revoked_time, revoked_time, NULL
  );

  UPDATE organization_signing_keys
     SET status = 'revoked', revoked_at = revoked_time
   WHERE id = test_id;

  BEGIN
    UPDATE organization_signing_keys
       SET revoked_at = revoked_time + interval '1 second'
     WHERE id = test_id;
    RAISE EXCEPTION USING ERRCODE = 'TM001', MESSAGE = 'FAIL: trigger allowed revoked_at mutation';
  EXCEPTION
    WHEN SQLSTATE 'P0001' THEN
      GET STACKED DIAGNOSTICS trigger_message = MESSAGE_TEXT;
      IF trigger_message <> 'registered signing key material is immutable' THEN
        RAISE;
      END IF;
      RAISE NOTICE 'PASS: PostgreSQL trigger blocked mutation of revoked_at';
  END;
END;
$verify$;

ROLLBACK;
