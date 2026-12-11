package bio

import "testing"

func TestWP5ChannelStampedProvenance(t *testing.T) {
	cases := []struct {
		name      string
		channel   string
		src       string
		prov      string
		humanSig  bool
		agentSig  bool
		wantProv  string
		wantError string
	}{
		// MCP full profile ceiling: max unsigned told:agent; told:agent✓ iff agent SSHSIG; told:human rejected!
		{"mcp_agent_unsigned", "mcp", "told:agent", "", false, false, "told:agent", ""},
		{"mcp_agent_signed", "mcp", "told:agent", "", false, true, "told:agent✓", ""},
		{"mcp_inferred", "mcp", "inferred", "", false, false, "inferred:agent", ""},
		{"mcp_forged_human", "mcp", "told:human", "", false, false, "", ErrProvenance},
		{"mcp_forged_human_prov", "mcp", "told:agent", "told:human", false, false, "", ErrProvenance},
		{"mcp_forged_sig_check", "mcp", "told:agent", "told:agent✓", false, false, "", ErrProvenance},
		// Interactive CLI: allows told:human and told:human✓ with sig.
		{"cli_interactive_human", "cli", "told:human", "", false, false, "told:human", ""},
		{"cli_interactive_human_signed", "cli", "told:human", "", true, false, "told:human✓", ""},
		{"cli_interactive_forged_check", "cli", "told:human", "told:human✓", false, false, "", ErrProvenance},
		// Non-interactive CLI / pipe / hook: unsigned ceiling told:agent; told:human✓ iff human controller sig.
		{"cli_nonint_default", "cli-noninteractive", "", "", false, false, "told:agent", ""},
		{"cli_nonint_human_unsigned_rejected", "cli-noninteractive", "told:human", "", false, false, "", ErrProvenance},
		{"cli_nonint_human_signed_ok", "cli-noninteractive", "told:human", "", true, false, "told:human✓", ""},
		{"pipe_human_unsigned_rejected", "pipe", "told:human", "", false, false, "", ErrProvenance},
		{"hook_agent_ok", "hook", "told:agent", "", false, false, "told:agent", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, gotProv, err := ValidateChannelProvenance(tc.channel, tc.src, tc.prov, tc.humanSig, tc.agentSig)
			if tc.wantError != "" {
				if err == nil || ErrorPayload(err).Code != tc.wantError {
					t.Fatalf("got err=%v prov=%q, want error %s", err, gotProv, tc.wantError)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotProv != tc.wantProv {
				t.Fatalf("provenance=%q want %q", gotProv, tc.wantProv)
			}
		})
	}
}
