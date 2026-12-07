package daemon

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestEventShardKey(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"2026-11-22 00:23:27", "2026-11-22"},
		{"2026-11-22T00:23:27Z", "2026-11-22"},
		{"2026-11-22", "2026-11-22"},
		{"", eventsShardUnknown},
		{"2026-13-40 00:00:00", eventsShardUnknown},
		{"garbage-value", eventsShardUnknown},
		{"../../etc/pw", eventsShardUnknown},
	}
	for _, tt := range tests {
		if got := eventShardKey(tt.in); got != tt.want {
			t.Errorf("eventShardKey(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestShardEventRows(t *testing.T) {
	rows := []json.RawMessage{
		json.RawMessage(`{"id":"b","created_at":"2026-11-22 00:00:01"}`),
		json.RawMessage(`{ "id" : "a", "created_at" : "2026-11-22 09:00:00" }`),
		json.RawMessage(`{"id":"c","created_at":"2026-12-01 10:00:00"}`),
		json.RawMessage(`{"id":"d"}`),
	}
	shards, err := shardEventRows(rows)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"2026-11-22":       `{"id":"b","created_at":"2026-11-22 00:00:01"}` + "\n" + `{"id":"a","created_at":"2026-11-22 09:00:00"}` + "\n",
		"2026-12-01":       `{"id":"c","created_at":"2026-12-01 10:00:00"}` + "\n",
		eventsShardUnknown: `{"id":"d"}` + "\n",
	}
	if len(shards) != len(want) {
		t.Fatalf("got %d shards (%v), want %d", len(shards), keys(shards), len(want))
	}
	for k, v := range want {
		if string(shards[k]) != v {
			t.Errorf("shard %s = %q, want %q", k, shards[k], v)
		}
	}
}

func TestWriteEventShards_WritesPrunesAndRemovesLegacy(t *testing.T) {
	dbDir := t.TempDir()
	evDir := filepath.Join(dbDir, eventsShardDir)
	if err := os.MkdirAll(evDir, 0755); err != nil {
		t.Fatal(err)
	}
	// Legacy single-file export, a stale day shard, and an unrelated file.
	mustWrite(t, filepath.Join(dbDir, "events.jsonl"), "old\n")
	mustWrite(t, filepath.Join(evDir, "2026-09-01.jsonl"), "pruned day\n")
	mustWrite(t, filepath.Join(evDir, "README"), "keep me\n")

	shards := map[string][]byte{
		"2026-11-22": []byte("x\n"),
		"2026-12-01": []byte("y\n"),
	}
	if err := writeEventShards(dbDir, shards); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(filepath.Join(dbDir, "events.jsonl")); !os.IsNotExist(err) {
		t.Errorf("legacy events.jsonl should be removed, stat err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(evDir, "2026-09-01.jsonl")); !os.IsNotExist(err) {
		t.Errorf("stale shard should be removed, stat err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(evDir, "README")); err != nil {
		t.Errorf("non-jsonl file should be kept: %v", err)
	}
	for k, v := range shards {
		got, err := os.ReadFile(filepath.Join(evDir, k+".jsonl"))
		if err != nil || string(got) != string(v) {
			t.Errorf("shard %s = %q (%v), want %q", k, got, err, v)
		}
	}

	// Rewriting identical content leaves the file untouched (mtime preserved).
	p := filepath.Join(evDir, "2026-11-22.jsonl")
	before, _ := os.Stat(p)
	if err := writeEventShards(dbDir, shards); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(p)
	if !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("unchanged shard was rewritten")
	}
}

// TestSquashBacklogIfNeeded exercises the squash against a real bare remote:
// below the threshold nothing happens; above it the branch becomes one commit
// on top of origin with the same tree, the old history is kept under
// refs/backup-backlog/, and a plain push then fast-forwards the remote.
func TestSquashBacklogIfNeeded(t *testing.T) {
	remote := t.TempDir()
	runGit(t, remote, "init", "--bare", "-b", "main")

	repo := t.TempDir()
	initGitRepo(t, repo)
	runGit(t, repo, "branch", "-M", "main")
	runGit(t, repo, "remote", "add", "origin", remote)
	runGit(t, repo, "push", "-q", "origin", "main")

	// The push above created refs/remotes/origin/main; now build a backlog.
	for i := 0; i < 5; i++ {
		mustWrite(t, filepath.Join(repo, "data.jsonl"), strings.Repeat("row\n", i+1))
		commitAll(t, repo, "snap "+strconv.Itoa(i))
	}

	n, ref, err := squashBacklogIfNeeded(repo, "main", 5)
	if err != nil || n != 0 || ref != "" {
		t.Fatalf("at threshold: got (%d, %q, %v), want no-op", n, ref, err)
	}

	mustWrite(t, filepath.Join(repo, "data.jsonl"), "final\n")
	commitAll(t, repo, "snap 5")
	oldHead := gitOut(t, repo, "rev-parse", "HEAD")
	oldTree := gitOut(t, repo, "rev-parse", "HEAD^{tree}")
	origin := gitOut(t, repo, "rev-parse", "refs/remotes/origin/main")

	n, ref, err = squashBacklogIfNeeded(repo, "main", 5)
	if err != nil {
		t.Fatal(err)
	}
	if n != 6 {
		t.Errorf("squashed %d commits, want 6", n)
	}
	if !strings.HasPrefix(ref, "refs/backup-backlog/") {
		t.Errorf("kept ref = %q", ref)
	}
	if got := gitOut(t, repo, "rev-parse", ref); got != oldHead {
		t.Errorf("kept ref points at %s, want old HEAD %s", got, oldHead)
	}
	if got := gitOut(t, repo, "rev-parse", "HEAD^{tree}"); got != oldTree {
		t.Errorf("squash changed the tree")
	}
	if got := gitOut(t, repo, "rev-parse", "HEAD^"); got != origin {
		t.Errorf("squash parent = %s, want origin %s", got, origin)
	}
	if got := gitOut(t, repo, "rev-list", "--count", "refs/remotes/origin/main..HEAD"); got != "1" {
		t.Errorf("ahead after squash = %s, want 1", got)
	}
	if status := gitOut(t, repo, "status", "--porcelain"); status != "" {
		t.Errorf("work tree dirty after squash: %q", status)
	}

	runGit(t, repo, "push", "-q", "origin", "main")
	if got := gitOut(t, remote, "rev-parse", "main"); got != gitOut(t, repo, "rev-parse", "HEAD") {
		t.Errorf("remote not fast-forwarded to squash commit")
	}
}

func TestSquashBacklogIfNeeded_NoRemoteTrackingRef(t *testing.T) {
	repo := t.TempDir()
	initGitRepo(t, repo)
	n, ref, err := squashBacklogIfNeeded(repo, "main", 0)
	if err != nil || n != 0 || ref != "" {
		t.Fatalf("got (%d, %q, %v), want no-op without origin tracking ref", n, ref, err)
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
}

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}

func keys(m map[string][]byte) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
