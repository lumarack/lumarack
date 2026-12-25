-- 0046_schedule_once: a schedule that runs one time (R0.18; G3, T207, T208,
-- T216). once is its date and time in the schedule's zone, such as
-- 2026-12-30T04:00, and cron is empty then; '' for one that repeats. After its
-- time it is paused, with the reason "done" or why it did not run.
ALTER TABLE run_schedules ADD COLUMN once TEXT NOT NULL DEFAULT '' CHECK (length(once) IN (0, 16));
