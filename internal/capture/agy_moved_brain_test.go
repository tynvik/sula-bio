package capture

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Moving only brain/ to another volume must not lose the project a conversation
// belongs to: the index stays in the original app data dir.
func TestAgyMetadataFollowsMovedBrainDir(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	appDir := filepath.Join(home, ".gemini", "antigravity-cli")
	vault := filepath.Join(tmp, "vault", "antigravity")
	stranger := filepath.Join(tmp, "stranger", "antigravity")
	const conv = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	uri := "file://" + filepath.ToSlash(filepath.Join(tmp, "proj"))

	transcript := func(dir string) string {
		return filepath.Join(dir, "brain", conv, ".system_generated", "logs", "transcript.jsonl")
	}
	write := func(p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	line := `{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","content":"hi"}` + "\n"
	write(transcript(vault), line)
	write(transcript(stranger), line)
	write(filepath.Join(appDir, "conversation_summaries.db"), "mock-sqlite")
	write(filepath.Join(appDir, "history.jsonl"), fmt.Sprintf(`{"conversationId":%q,"workspaceUris":[%q]}`+"\n", conv, uri))
	if err := os.Symlink(filepath.Join(vault, "brain"), filepath.Join(appDir, "brain")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	check := func(name string, got map[string]ExtractContext, p string, want bool) {
		t.Helper()
		ec := got[filepath.Clean(p)]
		if has := len(ec.WorkspaceURIs) == 1 && ec.WorkspaceURIs[0] == uri; has != want {
			t.Fatalf("%s: workspace found=%v, want %v (%+v)", name, has, want, ec)
		}
	}
	mock := &mockSQLiteRunner{csvPayload: fmt.Sprintf("%s,\"T\",\"[%q]\"\n", conv, uri)}
	p := transcript(vault)
	check("index db", hydrateAgyMetadataBatch(context.Background(), []string{p}, true, mock), p, true)
	check("history fallback", hydrateAgyMetadataBatch(context.Background(), []string{p}, false, nil), p, true)
	// A brain/ dir the user's app data dir does not link to gets nothing from it.
	p = transcript(stranger)
	check("unrelated dir", hydrateAgyMetadataBatch(context.Background(), []string{p}, true, mock), p, false)
}
