-- 0006_credential_secret_type: a credential profile's secret is a password
-- or an SSH private key (T2.3a). kind keeps the plan's two values, ssh and
-- bmc; BMC profiles hold passwords only. The credential service enforces
-- both; the triggers stop other writers. ALTER TABLE cannot add a CHECK to
-- the existing kind column, hence triggers.
ALTER TABLE credential_profiles ADD COLUMN secret_type TEXT NOT NULL DEFAULT 'password'
	CHECK (secret_type IN ('password', 'private_key'));

CREATE TRIGGER credential_profiles_kind_insert BEFORE INSERT ON credential_profiles
WHEN NEW.kind NOT IN ('ssh', 'bmc') OR (NEW.kind = 'bmc' AND NEW.secret_type <> 'password')
BEGIN
	SELECT RAISE(ABORT, 'credential profile kind or secret type is not valid');
END;

CREATE TRIGGER credential_profiles_kind_update BEFORE UPDATE OF kind, secret_type ON credential_profiles
WHEN NEW.kind NOT IN ('ssh', 'bmc') OR (NEW.kind = 'bmc' AND NEW.secret_type <> 'password')
BEGIN
	SELECT RAISE(ABORT, 'credential profile kind or secret type is not valid');
END;
