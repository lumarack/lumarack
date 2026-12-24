-- 0037_audit_indexes: the audit page and the reports read the log by
-- workspace, user, action and host (R0.14, T178). Only indexes: the
-- append-only triggers and every row stay as they are.
--
-- Events about a host name it in the details, or in the target ("host:<id>").
CREATE INDEX audit_events_workspace_seq ON audit_events (workspace_id, seq);
CREATE INDEX audit_events_user_seq ON audit_events (user_id, seq);
CREATE INDEX audit_events_action_seq ON audit_events (action, seq);
CREATE INDEX audit_events_host_seq ON audit_events (json_extract(details, '$.host'), seq);
CREATE INDEX audit_events_target_seq ON audit_events (target, seq);
