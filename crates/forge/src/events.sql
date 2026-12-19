-- Schema 7. Sequence numbers and retention are local to each repository.
CREATE TABLE repo_events (
    repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    number INTEGER,
    tip TEXT NOT NULL,
    state TEXT NOT NULL,
    actor INTEGER,
    context TEXT,
    PRIMARY KEY (repo_id, seq)
) WITHOUT ROWID;

CREATE TRIGGER trim_events AFTER INSERT ON repo_events BEGIN
    DELETE FROM repo_events WHERE repo_id = NEW.repo_id AND seq <= NEW.seq - 4096;
END;

CREATE TRIGGER pull_opened AFTER INSERT ON pulls BEGIN
    INSERT INTO repo_events SELECT NEW.repo_id, coalesce(max(seq),0)+1,
        'pull', NEW.number, NEW.head_sha, NEW.state, NEW.creator_id, NULL
        FROM repo_events WHERE repo_id = NEW.repo_id;
END;

CREATE TRIGGER pull_changed AFTER UPDATE ON pulls
WHEN OLD.state <> NEW.state OR OLD.head_sha <> NEW.head_sha OR OLD.base_sha <> NEW.base_sha BEGIN
    INSERT INTO repo_events SELECT NEW.repo_id, coalesce(max(seq),0)+1,
        'pull', NEW.number, NEW.head_sha, NEW.state, NULL, NULL
        FROM repo_events WHERE repo_id = NEW.repo_id;
END;

CREATE TRIGGER status_created AFTER INSERT ON commit_statuses BEGIN
    INSERT INTO repo_events SELECT NEW.repo_id, coalesce(max(seq),0)+1,
        'status', NULL, NEW.sha, NEW.state, NEW.creator_id, NEW.context
        FROM repo_events WHERE repo_id = NEW.repo_id;
END;

CREATE TRIGGER review_created AFTER INSERT ON reviews WHEN NEW.state <> 'PENDING' BEGIN
    INSERT INTO repo_events SELECT NEW.repo_id, coalesce(max(seq),0)+1,
        'review', NEW.pull_number, NEW.commit_id, NEW.state, NEW.reviewer_id, NULL
        FROM repo_events WHERE repo_id = NEW.repo_id;
END;
