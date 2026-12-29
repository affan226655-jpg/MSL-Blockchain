CREATE TABLE pulse (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, data TEXT NOT NULL);
--> statement-breakpoint
CREATE TABLE jobs (id TEXT PRIMARY KEY, ts INTEGER NOT NULL, client TEXT NOT NULL, req TEXT NOT NULL, response TEXT);
--> statement-breakpoint
CREATE INDEX jobsTime ON jobs(ts);
--> statement-breakpoint
CREATE TABLE limits (key TEXT PRIMARY KEY, ts INTEGER NOT NULL, count INTEGER NOT NULL);
