package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/steveyegge/gastown/internal/constants"
	"github.com/steveyegge/gastown/internal/util"
)

const (
	defaultJsonlGitBackupInterval = 15 * time.Minute
	jsonlExportTimeout            = 60 * time.Second
	gitPushTimeout                = 120 * time.Second
	gitCmdTimeout                 = 30 * time.Second
	maxConsecutivePushFailures    = 3
	defaultSpikeThreshold         = 0.50 // 50% delta triggers halt (was 20%, too sensitive for bulk ops)
)

// testPollutionPatterns matches issue IDs or titles that indicate test data leaked
// into production exports. These records are filtered out before writing JSONL.
var testPollutionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)^Test Issue`),                      // title: "Test Issue ..."
	regexp.MustCompile(`(?i)^test[_\s]`),                       // title: "test_something" or "test something"
	regexp.MustCompile(`^bd-[0-9]{1,2}$`),                      // id: bd-1, bd-99 (suspiciously short IDs)
	regexp.MustCompile(`^bd-[a-z]{3,5}[0-9]{1,2}$`),            // id: bd-abc12 (test-style IDs)
	regexp.MustCompile(`^(testdb_|beads_t|beads_pt|doctest_)`), // id prefixes from test databases
	regexp.MustCompile(`(?i)^--help`),                          // title: "--help" CLI artifacts
	regexp.MustCompile(`(?i)^Usage:\s`),                        // title: "Usage: ..." CLI help output
	regexp.MustCompile(`^offlinebrew-`),                        // id: offlinebrew-* test prefixes
	regexp.MustCompile(`-wisp-`),                               // id: wisp-pattern IDs leaked into issues table
}

// validDBName matches safe database names (alphanumeric, underscore, hyphen).
var validDBName = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// scrubQuery is the WHERE clause for filtering ephemeral data.
// Kept separate from Sprintf to avoid %% confusion.
// The query selects only durable work product (bugs, features, tasks, epics, chores).
const scrubWhereClause = ` WHERE (ephemeral IS NULL OR ephemeral != 1)` +
	` AND status != 'tombstone'` +
	` AND issue_type NOT IN ('message', 'event', 'agent', 'convoy', 'molecule', 'role', 'merge-request', 'rig')` +
	` AND id NOT LIKE '%-wisp-%'` +
	` AND id NOT LIKE '%-cv-%'` +
	` AND id NOT LIKE '%-wf-%'` +
	` AND id NOT LIKE 'test%'` +
	` AND id NOT LIKE 'beads\_t%'` +
	` AND id NOT LIKE 'beads\_pt%'` +
	` AND id NOT LIKE 'doctest\_%'` +
	` AND id NOT LIKE 'offlinebrew-%'` +
	` AND title NOT LIKE '--%'` +
	` AND title NOT LIKE 'Usage: %'` +
	` ORDER BY id`

// jsonlGitBackupInterval returns the configured interval, or the default (15m).
func jsonlGitBackupInterval(config *DaemonPatrolConfig) time.Duration {
	if config != nil && config.Patrols != nil && config.Patrols.JsonlGitBackup != nil {
		if config.Patrols.JsonlGitBackup.IntervalStr != "" {
			if d, err := time.ParseDuration(config.Patrols.JsonlGitBackup.IntervalStr); err == nil && d > 0 {
				return d
			}
		}
	}
	return defaultJsonlGitBackupInterval
}

// syncJsonlGitBackup exports issues from each database to JSONL, scrubs ephemeral data,
// and commits/pushes to a git repository.
// Non-fatal: errors are logged but don't stop the daemon.
func (d *Daemon) syncJsonlGitBackup() {
	if !d.isPatrolActive("jsonl_git_backup") {
		return
	}

	// Pour molecule for observability (nil-safe — all methods are no-ops on nil).
	mol := d.pourDogMolecule(constants.MolDogJSONL, nil)
	defer mol.close()

	config := d.patrolConfig.Patrols.JsonlGitBackup

	// Resolve git repo path.
	gitRepo := config.GitRepo
	if gitRepo == "" {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			d.logger.Printf("jsonl_git_backup: cannot determine home dir: %v", err)
			return
		}
		gitRepo = filepath.Join(homeDir, ".dolt-archive", "git")
	}

	// Verify git repo exists.
	if _, err := os.Stat(filepath.Join(gitRepo, ".git")); os.IsNotExist(err) {
		d.logger.Printf("jsonl_git_backup: git repo %s does not exist, skipping", gitRepo)
		return
	}

	// Determine whether to scrub (default true).
	scrub := true
	if config.Scrub != nil {
		scrub = *config.Scrub
	}

	// Get database list.
	databases := config.Databases
	if len(databases) == 0 {
		d.logger.Printf("jsonl_git_backup: no databases configured, skipping")
		return
	}

	// Resolve Dolt data dir for auto-discovery of running server.
	var dataDir string
	if d.doltServer != nil && d.doltServer.IsEnabled() && d.doltServer.config.DataDir != "" {
		dataDir = d.doltServer.config.DataDir
	} else {
		dataDir = filepath.Join(d.config.TownRoot, ".dolt-data")
	}
	if _, err := os.Stat(dataDir); os.IsNotExist(err) {
		d.logger.Printf("jsonl_git_backup: data dir %s does not exist, skipping", dataDir)
		return
	}

	d.logger.Printf("jsonl_git_backup: exporting %d database(s) to %s (scrub=%v)", len(databases), gitRepo, scrub)

	exported := 0
	var failed []string
	counts := make(map[string]int)
	for _, db := range databases {
		n, err := d.exportDatabaseToJsonl(db, gitRepo, dataDir, scrub)
		if err != nil {
			d.logger.Printf("jsonl_git_backup: %s: export failed: %v", db, err)
			failed = append(failed, db)
		} else {
			counts[db] = n
			exported++
		}
	}

	if exported == 0 {
		d.logger.Printf("jsonl_git_backup: no databases exported successfully")
		mol.failStep("export", "no databases exported successfully")
		return
	}

	mol.closeStep("export")

	// Phase D: Pollution firewall — filter test data from exports.
	removed := d.applyPollutionFilter(gitRepo, databases)
	if removed > 0 {
		d.logger.Printf("jsonl_git_backup: filtered %d total test-pollution record(s)", removed)
		// Recount after filtering so spike detection uses accurate numbers.
		recountAfterFilter(gitRepo, databases, counts)
	}

	// Post-scrub verification: re-scan output for any remaining pollution.
	if remaining := d.verifyNoPollution(gitRepo, databases); remaining > 0 {
		d.logger.Printf("jsonl_git_backup: WARNING: %d suspicious record(s) survived scrub+filter", remaining)
		d.escalate("jsonl_git_backup", fmt.Sprintf("post-scrub verification found %d suspicious records — review JSONL exports", remaining))
	}

	mol.closeStep("verify")

	// Phase D: Spike detection — compare current counts to previous commit.
	threshold := spikeThreshold(config)
	spikes := d.verifyExportCounts(gitRepo, databases, counts, threshold)
	if len(spikes) > 0 {
		report := formatSpikeReport(spikes)
		d.logger.Printf("jsonl_git_backup: HALTING — spike detected:\n%s", report)
		d.escalate("jsonl_git_backup", report)
		mol.failStep("push", "spike detected")
		return // Do NOT commit — spike detected.
	}

	// Commit and push if anything changed.
	// Include failed databases in commit message so staleness is visible.
	pushStatus := "ok"
	if err := d.commitAndPushJsonlBackup(gitRepo, databases, counts, failed); err != nil {
		d.logger.Printf("jsonl_git_backup: git operations failed: %v", err)
		pushStatus = "failed"
		mol.failStep("push", err.Error())
		d.jsonlPushFailures++
		if d.jsonlPushFailures >= maxConsecutivePushFailures {
			d.logger.Printf("jsonl_git_backup: ESCALATION: %d consecutive push failures", d.jsonlPushFailures)
			d.escalate("jsonl_git_backup", fmt.Sprintf("git push failed %d consecutive times", d.jsonlPushFailures))
			// Reset to avoid flooding escalations every tick.
			d.jsonlPushFailures = 0
		}
	} else {
		d.jsonlPushFailures = 0
		mol.closeStep("push")
	}

	d.logger.Printf("jsonl_git_backup: exported %d/%d database(s), push=%s", exported, len(databases), pushStatus)
	mol.closeStep("report")
}

// supplementalTables lists non-issues tables to include in JSONL backup.
// These contain structural data (dependencies, labels, config) that would be
// lost if we only backed up the issues table. Wisp tables are excluded — they
// contain high-volume ephemeral data handled by the Reaper Dog.
//
// The events table is NOT listed here: it is exported separately by
// exportEventsSharded into one file per UTC day (see eventsShardDir).
var supplementalTables = []string{
	"comments",
	"config",
	"dependencies",
	"labels",
	"metadata",
}

// eventsShardDir is the per-database subdirectory holding the events table,
// split into one {YYYY-MM-DD}.jsonl file per day of created_at.
//
// Before sharding, events went to a single {db}/events.jsonl ordered by its
// UUID primary key, so every new event landed at a random offset and every
// run rewrote the whole file. In hq that file reached 72 MB (GitHub warns at
// 50 MB and rejects at 100 MB), and each 15-minute commit carried a fresh copy
// of it — a 13-day push outage left a ~79 GB backlog that could not be pushed
// at all (hq-a3giu). Day shards ordered by (created_at, id) are append-only in
// practice: a run rewrites only today's shard, and past days dedupe in git.
const eventsShardDir = "events"

// eventsShardUnknown names the shard for rows whose created_at cannot be parsed.
const eventsShardUnknown = "unknown"

// backlogSquashThreshold is how many local commits may sit unpushed before the
// next push collapses them into a single commit on top of the remote branch.
// At the default 15-minute interval this is one day of snapshots. Pushing the
// full backlog after a long outage can exceed what GitHub accepts in one push
// (it closes the connection), so the backup would never catch up on its own.
const backlogSquashThreshold = 96

// exportDatabaseToJsonl exports the issues table (with optional scrub) and all
// supplemental tables to JSONL files in {gitRepo}/{db}/ directory.
//
// Issues go to {db}/issues.jsonl (scrubbed). Other tables go to {db}/{table}.jsonl.
// Also writes a legacy {db}.jsonl (symlink to {db}/issues.jsonl) for backward compat.
//
// Returns the total number of records exported across all tables.
func (d *Daemon) exportDatabaseToJsonl(db, gitRepo, dataDir string, scrub bool) (int, error) {
	if !validDBName.MatchString(db) {
		return 0, fmt.Errorf("invalid database name: %q", db)
	}

	// Create per-database subdirectory.
	dbDir := filepath.Join(gitRepo, db)
	if err := os.MkdirAll(dbDir, 0755); err != nil {
		return 0, fmt.Errorf("creating dir %s: %w", dbDir, err)
	}

	total := 0

	// 1. Export issues table (with scrub filter).
	var query string
	if scrub {
		query = "SELECT * FROM `" + db + "`.issues" + scrubWhereClause
	} else {
		query = "SELECT * FROM `" + db + "`.issues ORDER BY id"
	}
	n, err := d.exportTableToJsonl("issues", query, dbDir, dataDir)
	if err != nil {
		return 0, fmt.Errorf("issues: %w", err)
	}
	total += n

	// 2. Export supplemental tables (no scrub, full export).
	for _, table := range supplementalTables {
		tQuery := fmt.Sprintf("SELECT * FROM `%s`.`%s` ORDER BY 1", db, table)
		tn, err := d.exportTableToJsonl(table, tQuery, dbDir, dataDir)
		if err != nil {
			// Non-fatal for supplemental tables — log and continue.
			d.logger.Printf("jsonl_git_backup: %s/%s: export failed (non-fatal): %v", db, table, err)
			continue
		}
		total += tn
	}

	// 3. Export events, sharded by day (non-fatal, like other supplemental tables).
	tables := 1 + len(supplementalTables)
	en, err := d.exportEventsSharded(db, dbDir, dataDir)
	if err != nil {
		d.logger.Printf("jsonl_git_backup: %s/events: export failed (non-fatal): %v", db, err)
	} else {
		total += en
		tables++
	}

	d.logger.Printf("jsonl_git_backup: %s: exported %d records across %d tables", db, total, tables)
	return total, nil
}

// exportEventsSharded exports the events table to {dbDir}/events/{YYYY-MM-DD}.jsonl,
// one file per UTC day of created_at, rows ordered by (created_at, id). Shard
// files for days that no longer have rows are removed, as is the legacy
// single-file {dbDir}/events.jsonl. Returns the number of rows exported.
func (d *Daemon) exportEventsSharded(db, dbDir, dataDir string) (int, error) {
	query := fmt.Sprintf("SELECT * FROM `%s`.`events` ORDER BY created_at, id", db)
	rows, err := d.queryRowsJSON(query, dataDir)
	if err != nil {
		return 0, err
	}
	shards, err := shardEventRows(rows)
	if err != nil {
		return 0, err
	}
	if err := writeEventShards(dbDir, shards); err != nil {
		return 0, err
	}
	return len(rows), nil
}

// eventShardKey returns the day shard (YYYY-MM-DD) for a created_at value as
// emitted by `dolt sql -r json` ("2026-11-22 00:23:27"), or eventsShardUnknown.
func eventShardKey(createdAt string) string {
	if len(createdAt) >= 10 {
		if _, err := time.Parse("2006-01-02", createdAt[:10]); err == nil {
			return createdAt[:10]
		}
	}
	return eventsShardUnknown
}

// shardEventRows groups compacted JSON rows by the day of their created_at
// field, preserving input order within each shard.
func shardEventRows(rows []json.RawMessage) (map[string][]byte, error) {
	shards := make(map[string][]byte)
	for _, row := range rows {
		var compact bytes.Buffer
		if err := json.Compact(&compact, row); err != nil {
			return nil, fmt.Errorf("compacting JSON row: %w", err)
		}
		var meta struct {
			CreatedAt string `json:"created_at"`
		}
		key := eventsShardUnknown
		if err := json.Unmarshal(compact.Bytes(), &meta); err == nil {
			key = eventShardKey(meta.CreatedAt)
		}
		shards[key] = append(append(shards[key], compact.Bytes()...), '\n')
	}
	return shards, nil
}

// writeEventShards writes each shard to {dbDir}/events/{key}.jsonl atomically,
// skipping files whose content is unchanged, removes *.jsonl shards not present
// in shards, and removes the legacy {dbDir}/events.jsonl.
func writeEventShards(dbDir string, shards map[string][]byte) error {
	dir := filepath.Join(dbDir, eventsShardDir)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("creating dir %s: %w", dir, err)
	}

	for key, data := range shards {
		path := filepath.Join(dir, key+".jsonl")
		if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, data) {
			continue
		}
		if err := writeFileAtomic(path, data); err != nil {
			return err
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("reading %s: %w", dir, err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		if _, keep := shards[strings.TrimSuffix(name, ".jsonl")]; !keep {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				return fmt.Errorf("removing stale shard %s: %w", name, err)
			}
		}
	}

	legacy := filepath.Join(dbDir, "events.jsonl")
	if err := os.Remove(legacy); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing legacy %s: %w", legacy, err)
	}
	return nil
}

// writeFileAtomic writes data to path via a temp file and rename.
func writeFileAtomic(path string, data []byte) error {
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0644); err != nil {
		return fmt.Errorf("writing %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("renaming %s: %w", tmpPath, err)
	}
	return nil
}

// exportTableToJsonl runs a query and writes the result as JSONL to {dir}/{table}.jsonl.
// Connects to the running Dolt server via --host/--port to get current committed data,
// falling back to embedded mode (cmd.Dir=dataDir) if no server config is available.
// Returns the number of records exported.
func (d *Daemon) exportTableToJsonl(table, query, dir, dataDir string) (int, error) {
	rows, err := d.queryRowsJSON(query, dataDir)
	if err != nil {
		return 0, err
	}

	var buf bytes.Buffer
	for _, row := range rows {
		var compact bytes.Buffer
		if err := json.Compact(&compact, row); err != nil {
			return 0, fmt.Errorf("compacting JSON row: %w", err)
		}
		buf.Write(compact.Bytes())
		buf.WriteByte('\n')
	}

	if err := writeFileAtomic(filepath.Join(dir, table+".jsonl"), buf.Bytes()); err != nil {
		return 0, err
	}
	return len(rows), nil
}

// queryRowsJSON runs a query through `dolt sql -r json` and returns the rows.
// Connects to the running Dolt server via --host/--port to get current committed data,
// falling back to embedded mode (cmd.Dir=dataDir) if no server config is available.
func (d *Daemon) queryRowsJSON(query, dataDir string) ([]json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), jsonlExportTimeout)
	defer cancel()

	// Prefer querying the running server (accurate, up-to-date data) over embedded
	// mode (reads on-disk state which may lag behind server commits).
	host := "127.0.0.1"
	port := 3307
	user := "root"
	password := ""
	useServer := false
	if d.doltServer != nil && d.doltServer.IsEnabled() {
		if d.doltServer.config.Host != "" {
			host = d.doltServer.config.Host
		}
		if d.doltServer.config.Port != 0 {
			port = d.doltServer.config.Port
		}
		if d.doltServer.config.User != "" {
			user = d.doltServer.config.User
		}
		password = d.doltServer.config.Password
		useServer = true
	}

	var cmd *exec.Cmd
	if useServer {
		cmd = exec.CommandContext(ctx, "dolt",
			"--host", host,
			"--port", strconv.Itoa(port),
			"--no-tls",
			"-u", user,
			"-p", password,
			"sql", "-r", "json", "-q", query)
	} else {
		cmd = exec.CommandContext(ctx, "dolt", "sql", "-r", "json", "-q", query)
	}
	// Always set cmd.Dir to prevent stray .doltcfg/ creation (GH#2537).
	cmd.Dir = dataDir
	util.SetDetachedProcessGroup(cmd)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return nil, fmt.Errorf("%s: %s", err, errMsg)
		}
		return nil, err
	}

	var result struct {
		Rows []json.RawMessage `json:"rows"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		return nil, fmt.Errorf("parsing dolt output: %w", err)
	}
	return result.Rows, nil
}

// commitAndPushJsonlBackup stages, commits, and pushes JSONL files if changed.
// The commit message includes counts for successful exports AND names of failed
// databases, so partial failures are visible in git history.
func (d *Daemon) commitAndPushJsonlBackup(gitRepo string, databases []string, counts map[string]int, failed []string) error {
	// Stage all JSONL files (flat legacy files + subdirectory structure).
	// Use "." instead of "*/" to correctly handle initially-untracked subdirectories.
	if err := d.runGitCmd(gitRepo, gitCmdTimeout, "add", "-A", "."); err != nil {
		return fmt.Errorf("git add: %w", err)
	}

	// Check if there are staged changes.
	if err := d.runGitCmd(gitRepo, gitCmdTimeout, "diff", "--cached", "--quiet"); err == nil {
		d.logger.Printf("jsonl_git_backup: no changes to commit")
		return nil
	}

	// Build commit message with counts in deterministic order.
	timestamp := time.Now().Format("2006-01-02 15:04")
	var parts []string
	for _, db := range databases {
		if n, ok := counts[db]; ok {
			parts = append(parts, fmt.Sprintf("%s=%d", db, n))
		}
	}
	msg := fmt.Sprintf("backup %s: %s", timestamp, strings.Join(parts, " "))
	if len(failed) > 0 {
		sort.Strings(failed)
		msg += fmt.Sprintf(" [FAILED: %s]", strings.Join(failed, ", "))
	}

	// Commit.
	if err := d.runGitCmd(gitRepo, gitCmdTimeout, "commit", "-m", msg,
		"--author=Gas Town Daemon <daemon@gastown.local>"); err != nil {
		return fmt.Errorf("git commit: %w", err)
	}

	// Successful commit — clear any spike baseline since HEAD is now up to date.
	removeSpikeBaseline(gitRepo)

	// Push — only if a remote is configured. Skip gracefully if not.
	if d.hasGitRemote(gitRepo, "origin") {
		// Detect current branch name for push (master vs main).
		branch := d.currentGitBranch(gitRepo)
		if branch == "" {
			branch = "main" // fallback
		}
		// A long push outage leaves a backlog too large to push in one go;
		// collapse it first so the backup can catch up unattended (hq-a3giu).
		if squashed, keptRef, err := squashBacklogIfNeeded(gitRepo, branch, backlogSquashThreshold); err != nil {
			d.logger.Printf("jsonl_git_backup: backlog squash failed (pushing full history): %v", err)
		} else if squashed > 0 {
			d.logger.Printf("jsonl_git_backup: squashed %d unpushed commits into one (previous history kept at %s)", squashed, keptRef)
		}
		if err := d.runGitCmd(gitRepo, gitPushTimeout, "push", "origin", branch); err != nil {
			return fmt.Errorf("git push: %w", err)
		}
		d.logger.Printf("jsonl_git_backup: committed and pushed: %s", msg)
	} else {
		d.logger.Printf("jsonl_git_backup: committed (no remote configured, skipping push): %s", msg)
	}
	return nil
}

// squashBacklogIfNeeded collapses unpushed commits into a single commit when
// HEAD is more than threshold commits ahead of refs/remotes/origin/<branch>.
//
// The new commit has HEAD's tree and the remote-tracking commit as its only
// parent, so the push that follows is a small fast-forward instead of the whole
// backlog. The pre-squash HEAD is kept at refs/backup-backlog/<timestamp> so no
// local history is lost. The branch is moved with a compare-and-swap update-ref,
// and the index and work tree are untouched (the tree is identical).
//
// Returns the number of commits squashed (0 if nothing was done) and the ref
// holding the previous history. Without a remote-tracking ref (never pushed)
// it does nothing.
func squashBacklogIfNeeded(gitRepo, branch string, threshold int) (int, string, error) {
	remoteRef := "refs/remotes/origin/" + branch
	if _, err := gitOutput(gitRepo, "rev-parse", "--verify", "--quiet", remoteRef+"^{commit}"); err != nil {
		return 0, "", nil
	}
	out, err := gitOutput(gitRepo, "rev-list", "--count", remoteRef+"..HEAD")
	if err != nil {
		return 0, "", fmt.Errorf("counting unpushed commits: %w", err)
	}
	ahead, err := strconv.Atoi(out)
	if err != nil {
		return 0, "", fmt.Errorf("parsing rev-list count %q: %w", out, err)
	}
	if ahead <= threshold {
		return 0, "", nil
	}

	oldHead, err := gitOutput(gitRepo, "rev-parse", "HEAD")
	if err != nil {
		return 0, "", fmt.Errorf("resolving HEAD: %w", err)
	}
	remoteHead, err := gitOutput(gitRepo, "rev-parse", remoteRef)
	if err != nil {
		return 0, "", fmt.Errorf("resolving %s: %w", remoteRef, err)
	}

	now := time.Now()
	keptRef := "refs/backup-backlog/" + now.Format("20060102-150405")
	if _, err := gitOutput(gitRepo, "update-ref", keptRef, oldHead); err != nil {
		return 0, "", fmt.Errorf("saving backlog ref: %w", err)
	}

	msg := fmt.Sprintf("backup squash %s: %d unpushed snapshots collapsed into one (previous history: %s at %s)",
		now.Format("2006-01-02 15:04"), ahead, keptRef, shortSHA(oldHead))
	squash, err := gitOutput(gitRepo, "-c", "user.name=Gas Town Daemon", "-c", "user.email=daemon@gastown.local",
		"commit-tree", oldHead+"^{tree}", "-p", remoteHead, "-m", msg)
	if err != nil {
		return 0, "", fmt.Errorf("creating squash commit: %w", err)
	}
	if _, err := gitOutput(gitRepo, "update-ref", "-m", "jsonl_git_backup: squash unpushed backlog",
		"refs/heads/"+branch, squash, oldHead); err != nil {
		return 0, "", fmt.Errorf("moving %s to squash commit: %w", branch, err)
	}
	return ahead, keptRef, nil
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// gitOutput runs a git command in gitRepo and returns its trimmed stdout.
func gitOutput(gitRepo string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), gitCmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", gitRepo}, args...)...)
	cmd.Env = gitChildEnv()
	util.SetDetachedProcessGroup(cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		sub := args[0] // name the subcommand, skipping "-c key=value" pairs
		for i := 0; i < len(args); i++ {
			if args[i] == "-c" {
				i++
				continue
			}
			sub = args[i]
			break
		}
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return "", fmt.Errorf("git %s: %s", sub, msg)
		}
		return "", fmt.Errorf("git %s: %w", sub, err)
	}
	return strings.TrimSpace(stdout.String()), nil
}

// gitChildEnv returns os.Environ() augmented with HOME/USER/LOGNAME/SSH_AUTH_SOCK
// when missing. Daemon-launched git falls back to getpwuid(uid) for committer/author
// identity if $USER and $LOGNAME are absent; on macOS that lookup can fail with
// "No user exists for uid N" once the long-lived daemon's connection to
// opendirectoryd is no longer reachable. Forwarding these vars lets git use them
// directly and skip the system passwd lookup. See gh#zt1w.
func gitChildEnv() []string {
	env := os.Environ()
	have := make(map[string]bool, len(env))
	for _, kv := range env {
		if eq := strings.IndexByte(kv, '='); eq > 0 {
			have[kv[:eq]] = true
		}
	}

	if have["HOME"] && have["USER"] && have["LOGNAME"] {
		return env
	}

	// Recover identity vars from os/user. user.Current() consults $USER/$HOME
	// before falling back to getpwuid; if all three are missing it may itself
	// fail, in which case we return env unchanged and let git error normally.
	u, err := user.Current()
	if err != nil {
		return env
	}
	if !have["HOME"] && u.HomeDir != "" {
		env = append(env, "HOME="+u.HomeDir)
	}
	if !have["USER"] && u.Username != "" {
		env = append(env, "USER="+u.Username)
	}
	if !have["LOGNAME"] && u.Username != "" {
		env = append(env, "LOGNAME="+u.Username)
	}
	return env
}

// hasGitRemote checks if the named remote exists in the git repo.
func (d *Daemon) hasGitRemote(gitRepo, name string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), gitCmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "git", "-C", gitRepo, "remote", "get-url", name)
	cmd.Env = gitChildEnv()
	util.SetDetachedProcessGroup(cmd)
	return cmd.Run() == nil
}

// currentGitBranch returns the current branch name, or empty string on error.
func (d *Daemon) currentGitBranch(gitRepo string) string {
	ctx, cancel := context.WithTimeout(context.Background(), gitCmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "git", "-C", gitRepo, "rev-parse", "--abbrev-ref", "HEAD")
	cmd.Env = gitChildEnv()
	util.SetDetachedProcessGroup(cmd)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return ""
	}
	return strings.TrimSpace(stdout.String())
}

// runGitCmd runs a git command in the specified directory with the given timeout.
func (d *Daemon) runGitCmd(dir string, timeout time.Duration, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
	cmd.Env = gitChildEnv()
	util.SetDetachedProcessGroup(cmd)

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return fmt.Errorf("%s", errMsg)
		}
		return err
	}
	return nil
}

// escalate sends an escalation message to the mayor via gt escalate.
func (d *Daemon) escalate(source, message string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "gt", "escalate", "-s", "HIGH",
		fmt.Sprintf("%s: %s", source, message))
	cmd.Dir = d.config.TownRoot
	cmd.Env = append(os.Environ(), "BD_ACTOR=daemon")
	util.SetDetachedProcessGroup(cmd)
	if output, err := cmd.CombinedOutput(); err != nil {
		d.logger.Printf("jsonl_git_backup: escalation failed: %v (%s)", err, strings.TrimSpace(string(output)))
	}
}

// spikeThreshold returns the configured spike threshold or the default (20%).
func spikeThreshold(config *JsonlGitBackupConfig) float64 {
	if config != nil && config.SpikeThreshold != nil {
		t := *config.SpikeThreshold
		if t > 0 && t <= 1.0 {
			return t
		}
	}
	return defaultSpikeThreshold
}

// isTestPollution checks if a JSONL record looks like test data that leaked into
// production. Checks both "id" and "title" fields against known test patterns.
func isTestPollution(record map[string]interface{}) bool {
	for _, field := range []string{"id", "title"} {
		val, ok := record[field]
		if !ok {
			continue
		}
		s, ok := val.(string)
		if !ok {
			continue
		}
		for _, pat := range testPollutionPatterns {
			if pat.MatchString(s) {
				return true
			}
		}
	}
	return false
}

// filterTestPollution removes test-data records from a JSONL byte buffer.
// Returns the filtered buffer and the number of records removed.
func filterTestPollution(data []byte) ([]byte, int) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	// Increase buffer for large JSONL lines.
	scanner.Buffer(make([]byte, 0, 256*1024), 1024*1024)

	var out bytes.Buffer
	removed := 0
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var record map[string]interface{}
		if err := json.Unmarshal(line, &record); err != nil {
			// Can't parse — keep it (don't silently drop unknown data).
			out.Write(line)
			out.WriteByte('\n')
			continue
		}
		if isTestPollution(record) {
			removed++
			continue
		}
		out.Write(line)
		out.WriteByte('\n')
	}
	return out.Bytes(), removed
}

// previousCommitLineCount returns the line count of a file in the previous git
// commit (HEAD). Returns 0, nil if the file doesn't exist in HEAD (first export).
func previousCommitLineCount(gitRepo, relPath string) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), gitCmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "git", "-C", gitRepo, "show", "HEAD:"+filepath.ToSlash(relPath))
	cmd.Env = gitChildEnv()
	util.SetDetachedProcessGroup(cmd)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	// stderr intentionally not captured — "does not exist" is an expected case.

	if err := cmd.Run(); err != nil {
		// File doesn't exist in HEAD — first export, no baseline.
		return 0, nil
	}

	lines := 0
	scanner := bufio.NewScanner(&stdout)
	for scanner.Scan() {
		lines++
	}
	return lines, nil
}

// spikeInfo holds the result of a spike check for a single database file.
type spikeInfo struct {
	DB       string
	File     string
	Previous int
	Current  int
	Delta    float64 // absolute fractional change (0.0–1.0+)
}

// spikeBaseline records counts from a halted export so that subsequent runs
// can detect when the count has stabilized at a new level.
type spikeBaseline struct {
	Counts    map[string]int `json:"counts"`
	Timestamp string         `json:"timestamp"`
}

const spikeBaselineFile = ".spike-counts.json"

// loadSpikeBaseline reads the spike baseline file from the git repo directory.
// Returns nil if the file doesn't exist or can't be parsed.
func loadSpikeBaseline(gitRepo string) *spikeBaseline {
	path := filepath.Join(gitRepo, spikeBaselineFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var sb spikeBaseline
	if err := json.Unmarshal(data, &sb); err != nil {
		return nil
	}
	return &sb
}

// saveSpikeBaseline writes the current counts as a spike baseline file.
// Also ensures the file is git-ignored so it doesn't get committed.
func saveSpikeBaseline(gitRepo string, counts map[string]int) error {
	sb := spikeBaseline{
		Counts:    counts,
		Timestamp: time.Now().Format(time.RFC3339),
	}
	data, err := json.MarshalIndent(sb, "", "  ")
	if err != nil {
		return err
	}
	// Ensure the spike baseline file is git-ignored.
	ensureGitIgnore(gitRepo, spikeBaselineFile)
	return os.WriteFile(filepath.Join(gitRepo, spikeBaselineFile), data, 0644)
}

// ensureGitIgnore adds an entry to .gitignore if not already present.
func ensureGitIgnore(gitRepo, entry string) {
	ignorePath := filepath.Join(gitRepo, ".gitignore")
	data, _ := os.ReadFile(ignorePath)
	content := string(data)
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) == entry {
			return // Already present.
		}
	}
	// Append the entry.
	if len(content) > 0 && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	content += entry + "\n"
	if err := os.WriteFile(ignorePath, []byte(content), 0644); err != nil {
		// Non-fatal: spike-baseline writes still work without the ignore entry.
		return
	}
}

// removeSpikeBaseline removes the spike baseline file after a successful commit.
func removeSpikeBaseline(gitRepo string) {
	os.Remove(filepath.Join(gitRepo, spikeBaselineFile))
}

// verifyExportCounts compares current export line counts against the previous
// commit for each database. Returns a list of anomalies that exceed the spike
// threshold. On first export (no baseline), verification is skipped.
//
// Asymmetric thresholds: drops (possible data loss) use the configured threshold;
// increases (new issues filed) use 2x the threshold since growth is normal.
// Small absolute changes (<20 records) are always allowed to avoid false alarms
// on small databases.
//
// Recovery mechanism: when spike detection fires, a baseline file is saved with
// the current counts. On the next run, if the current count is stable relative
// to the spike baseline (within threshold), the spike is cleared and the export
// proceeds. This prevents permanent blocking after legitimate large changes
// (e.g., Reaper purges, filter updates).
func (d *Daemon) verifyExportCounts(gitRepo string, databases []string, counts map[string]int, threshold float64) []spikeInfo {
	const minAbsoluteDelta = 20 // ignore changes smaller than this many records

	var spikes []spikeInfo
	spikeBase := loadSpikeBaseline(gitRepo)

	for _, db := range databases {
		currentCount, ok := counts[db]
		if !ok {
			continue // database failed export, skip
		}

		relPath := filepath.Join(db, "issues.jsonl")
		prevCount, err := previousCommitLineCount(gitRepo, relPath)
		if err != nil {
			d.logger.Printf("jsonl_git_backup: verify: %s: error reading baseline: %v", db, err)
			continue
		}
		if prevCount == 0 {
			// First export — no baseline to compare against.
			d.logger.Printf("jsonl_git_backup: verify: %s: first export (%d records), skipping spike check", db, currentCount)
			continue
		}

		absDelta := currentCount - prevCount
		if absDelta < 0 {
			absDelta = -absDelta
		}
		// Small absolute changes are always fine — avoids false alarms on
		// small databases where a few issues cause large percentage swings.
		if absDelta < minAbsoluteDelta {
			continue
		}

		fractionalDelta := math.Abs(float64(currentCount-prevCount)) / float64(prevCount)

		// Asymmetric: increases are less suspicious than drops.
		// New issues being filed is normal growth; losing issues suggests data loss.
		effectiveThreshold := threshold
		if currentCount > prevCount {
			effectiveThreshold = threshold * 2 // 2x tolerance for growth
		}

		if fractionalDelta > effectiveThreshold {
			// Check spike baseline: if the current count is stable relative
			// to a previously-halted count, this is a confirmed new level.
			if spikeBase != nil {
				if baseCount, ok := spikeBase.Counts[db]; ok && baseCount > 0 {
					baseDelta := math.Abs(float64(currentCount-baseCount)) / float64(baseCount)
					if baseDelta <= threshold {
						d.logger.Printf("jsonl_git_backup: %s: count stable vs spike baseline (%d → %d, %.1f%% vs baseline %d), accepting new level",
							db, prevCount, currentCount, fractionalDelta*100, baseCount)
						continue // Stable relative to spike baseline — not a new spike.
					}
				}
			}

			spike := spikeInfo{
				DB:       db,
				File:     relPath,
				Previous: prevCount,
				Current:  currentCount,
				Delta:    fractionalDelta,
			}
			spikes = append(spikes, spike)

			direction := "jump"
			if currentCount < prevCount {
				direction = "drop"
			}
			d.logger.Printf("jsonl_git_backup: SPIKE DETECTED: %s: %s from %d to %d (%.1f%% %s, threshold %.1f%%)",
				db, direction, prevCount, currentCount, fractionalDelta*100, direction, effectiveThreshold*100)
		}
	}

	// Save or clear spike baseline depending on results.
	if len(spikes) > 0 {
		if err := saveSpikeBaseline(gitRepo, counts); err != nil {
			d.logger.Printf("jsonl_git_backup: failed to save spike baseline: %v", err)
		}
	}

	return spikes
}

// formatSpikeReport creates a human-readable summary of spike anomalies for escalation.
func formatSpikeReport(spikes []spikeInfo) string {
	var b strings.Builder
	b.WriteString("JSONL export spike detection triggered:\n")
	for _, s := range spikes {
		direction := "JUMP (possible pollution)"
		if s.Current < s.Previous {
			direction = "DROP (possible data loss)"
		}
		fmt.Fprintf(&b, "  %s: %d → %d (%.1f%% change) — %s\n",
			s.DB, s.Previous, s.Current, s.Delta*100, direction)
	}
	b.WriteString("Export halted. Manual review required.")
	return b.String()
}

// countFileLines counts the number of non-empty lines in a file.
func countFileLines(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	count := 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 256*1024), 1024*1024)
	for scanner.Scan() {
		if len(scanner.Bytes()) > 0 {
			count++
		}
	}
	return count, scanner.Err()
}

// recountAfterFilter re-reads the issues.jsonl file for each database to get
// accurate post-filter line counts. This is needed because counts from
// exportDatabaseToJsonl reflect pre-filter totals.
func recountAfterFilter(gitRepo string, databases []string, counts map[string]int) {
	for _, db := range databases {
		if _, ok := counts[db]; !ok {
			continue
		}
		issuesPath := filepath.Join(gitRepo, db, "issues.jsonl")
		n, err := countFileLines(issuesPath)
		if err != nil {
			continue
		}
		counts[db] = n
	}
}

// applyPollutionFilter reads each database's issues.jsonl, filters out test
// pollution records, and rewrites the file. Returns total records removed.
func (d *Daemon) applyPollutionFilter(gitRepo string, databases []string) int {
	totalRemoved := 0
	for _, db := range databases {
		issuesPath := filepath.Join(gitRepo, db, "issues.jsonl")
		data, err := os.ReadFile(issuesPath)
		if err != nil {
			continue
		}
		filtered, removed := filterTestPollution(data)
		if removed > 0 {
			d.logger.Printf("jsonl_git_backup: %s: filtered %d test-pollution record(s)", db, removed)
			if err := os.WriteFile(issuesPath, filtered, 0644); err != nil {
				d.logger.Printf("jsonl_git_backup: %s: error writing filtered file: %v", db, err)
				continue
			}
			totalRemoved += removed
		}
	}
	return totalRemoved
}

// verifyNoPollution re-scans all exported issues.jsonl files for any remaining
// suspicious records that survived both the SQL scrub and the regex filter.
// Returns the total number of suspicious records found across all databases.
func (d *Daemon) verifyNoPollution(gitRepo string, databases []string) int {
	total := 0
	for _, db := range databases {
		issuesPath := filepath.Join(gitRepo, db, "issues.jsonl")
		data, err := os.ReadFile(issuesPath)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(bytes.NewReader(data))
		scanner.Buffer(make([]byte, 0, 256*1024), 1024*1024)
		for scanner.Scan() {
			line := scanner.Bytes()
			if len(line) == 0 {
				continue
			}
			var record map[string]interface{}
			if err := json.Unmarshal(line, &record); err != nil {
				continue
			}
			if isTestPollution(record) {
				id, _ := record["id"].(string)
				title, _ := record["title"].(string)
				d.logger.Printf("jsonl_git_backup: VERIFY FAIL: %s: suspicious record id=%q title=%q", db, id, title)
				total++
			}
		}
	}
	return total
}

// parseLineCount parses a line count from `wc -l` style output or plain integer.
func parseLineCount(s string) (int, error) {
	s = strings.TrimSpace(s)
	// wc -l output format: "  42 filename" or just "42"
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0, fmt.Errorf("empty input")
	}
	return strconv.Atoi(fields[0])
}
