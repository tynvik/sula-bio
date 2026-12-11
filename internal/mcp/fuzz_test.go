package mcp

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/guard"
	"github.com/tynvik/sula-bio/internal/route"
)

// FuzzNDJSONTransportAndMCPRequest fuzzes the Standard 1.0 stdio NDJSON
// transport (Content-Length rejection, oversized line rejection, malformed
// JSON-RPC 2.0 envelopes), sula-bio:// & file:// URI parsing, and read-only
// router dispatch against an isolated temp ledger with zero panics.
func FuzzNDJSONTransportAndMCPRequest(f *testing.F) {
	seeds := []string{
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\"}}\n",
		"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n",
		"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"resources/list\",\"params\":{}}\n",
		"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"resources/read\",\"params\":{\"uri\":\"sula-bio://entity/@here/world\"}}\n",
		"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"resources/read\",\"params\":{\"uri\":\"bio://entity/@here/world\"}}\n",
		"{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"bio_status\",\"arguments\":{}}}\n",
		"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"bio_world\",\"arguments\":{\"format\":\"text\"}}}\n",
		"{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":{\"name\":\"bio_record\",\"arguments\":{\"kind\":\"fact\",\"title\":\"x\"}}}\n",
		"Content-Length: 42\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}",
		"Content-Length: 0\n\n",
		"not json at all\n",
		"{}\n",
		"{\"jsonrpc\":\"1.0\",\"id\":\"x\",\"method\":\"ping\"}\n",
		"{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"tools/call\",\"params\":123}\n",
		strings.Repeat("a", 5000) + "\n",
		"sula-bio://entity/@here/world",
		"sula-bio://entity/@root:1/laws",
		"sula-bio://entity/e2aaaa/entry/k-1234",
		"file:///C:/Users/alice/repo",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	// Create one isolated temp ledger for the fuzz session (never touches host ledgers).
	base := f.TempDir()
	home := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	proj := filepath.Join(base, "proj")
	if err := os.MkdirAll(home, 0o700); err != nil {
		f.Fatal(err)
	}
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		f.Fatal(err)
	}
	if err := os.MkdirAll(proj, 0o700); err != nil {
		f.Fatal(err)
	}
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	if _, err := svc.InitializeV3(context.Background(), filepath.Join(home, ".sula-bio"), bio.ConfigV3{
		DisplayName: "fuzz-host",
		EntityKind:  "machine",
		AttachedTo:  bio.Attachment{Type: "proxy"},
	}, true); err != nil {
		f.Fatal(err)
	}
	if _, err := svc.InitializeV3(context.Background(), filepath.Join(proj, ".sula-bio"), bio.ConfigV3{
		DisplayName:     "fuzz-proj",
		EntityKind:      "project",
		LocalAttachment: true,
		AttachedTo:      bio.Attachment{Type: "path", Path: proj},
	}, true); err != nil {
		f.Fatal(err)
	}

	sess, err := route.OpenSession(route.SessionOptions{
		Profile:      route.Readonly,
		WorkspaceCWD: proj,
		UserHome:     home,
		UserConfig:   cfgDir,
		SystemRoot:   filepath.Join(base, "nosys"),
		EnvHome:      filepath.Join(base, "nothing"),
	})
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		// Cap payload size so fuzz iterations stay fast and bounded.
		if len(data) > 32<<10 {
			return
		}

		// 1. Fuzz URI parsers directly.
		rawStr := string(data)
		_, _, _, _ = ParseEntityURI(rawStr)
		_, _ = parseFileURI(rawStr)
		_, _ = parseWorkspaceParam(rawStr)

		// 2. Fuzz strict NDJSON stdio transport + JSON-RPC 2.0 router dispatch.
		eng := &Engine{
			Session:         sess,
			Bio:             svc,
			Guard:           &guard.Engine{Bio: svc},
			Version:         "1.0.0-fuzz",
			NoRefresh:       true,
			WorkspaceLocked: true,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var out bytes.Buffer
		_ = eng.Serve(ctx, bytes.NewReader(data), &out)

		// Content-Length framing MUST be rejected (never silently succeed as valid JSON-RPC).
		if strings.HasPrefix(strings.ToLower(strings.TrimLeft(rawStr, " \t\r\n")), "content-length:") {
			if out.Len() > 0 && !bytes.Contains(out.Bytes(), []byte(`"error"`)) {
				t.Fatalf("Content-Length framing was not rejected: %s", out.String())
			}
		}
	})
}
