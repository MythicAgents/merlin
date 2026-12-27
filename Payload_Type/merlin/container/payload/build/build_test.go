package build

import (
	"context"
	"strings"
	"testing"
	"time"

	structs "github.com/MythicMeta/MythicContainer/agent_structs"
)

// validC2Parameters returns a C2 profile parameter map that satisfies all of
// Build()'s C2-profile validation, so a test can reach the build-parameter
// checks (verbose/debug/arch/buildmode/httpClient/...) that come after it.
func validC2Parameters() map[string]interface{} {
	return map[string]interface{}{
		"AESPSK":            map[string]interface{}{"value": "none"},
		"headers":           map[string]interface{}{},
		"callback_port":     float64(443),
		"killdate":          "2024-03-14",
		"callback_interval": float64(10),
		"callback_jitter":   float64(23),
		"callback_host":     "https://example.com",
		"post_uri":          "data",
		"proxy_host":        "",
		"proxy_port":        "",
	}
}

// newBuildMessage builds a PayloadBuildMessage with a valid C2 profile and the
// supplied build parameters.
func newBuildMessage(buildParams map[string]interface{}) structs.PayloadBuildMessage {
	msg := structs.PayloadBuildMessage{
		SelectedOS: "linux",
		C2Profiles: []structs.PayloadBuildC2Profile{
			{
				Name:       "http",
				Parameters: validC2Parameters(),
			},
		},
	}
	msg.BuildParameters = structs.BuildParameters{Parameters: buildParams}
	return msg
}

// TestBuildMissingBuildmodeArg verifies that a failure to read the 'buildmode'
// build parameter is surfaced as an error rather than silently ignored. It
// guards the fix for the check that previously tested a stale 'ok' (left over
// from an earlier C2-profile map lookup) instead of the error returned by
// GetStringArg: before the fix the missing 'buildmode' slipped through and the
// build failed later with an unrelated error.
func TestBuildMissingBuildmodeArg(t *testing.T) {
	msg := newBuildMessage(map[string]interface{}{
		"verbose": false,
		"debug":   false,
		"arch":    "amd64",
		// buildmode intentionally omitted
	})

	resp := Build(context.Background(), msg)

	if !strings.Contains(resp.BuildStdErr, "error getting the 'buildmode' key") {
		t.Fatalf("expected a 'buildmode' key retrieval error, got BuildStdErr=%q", resp.BuildStdErr)
	}
}

// TestBuildMissingHTTPClientArg is the same guard for the 'httpClient' build
// parameter check, which had the identical stale-'ok' bug.
func TestBuildMissingHTTPClientArg(t *testing.T) {
	msg := newBuildMessage(map[string]interface{}{
		"verbose":   false,
		"debug":     false,
		"arch":      "amd64",
		"buildmode": "default",
		// httpClient intentionally omitted
	})

	resp := Build(context.Background(), msg)

	if !strings.Contains(resp.BuildStdErr, "error getting the 'httpClient' key") {
		t.Fatalf("expected a 'httpClient' key retrieval error, got BuildStdErr=%q", resp.BuildStdErr)
	}
}

// TestTLSFlags verifies that the ja3 and parrot build parameters reach the
// Agent's linker flags, and that an empty one adds nothing. It guards the fix
// for the parrot parameter, which Mythic offered but the build never read.
func TestTLSFlags(t *testing.T) {
	const ja3 = "771,49195-49199-47,0-10-11-13,23-24,0"
	for name, test := range map[string]struct{ ja3, parrot, want string }{
		"neither": {"", "", ""},
		"ja3":     {ja3, "", ` -X "main.ja3=` + ja3 + `"`},
		"parrot":  {"", "HelloFirefox_Auto", ` -X "main.parrot=HelloFirefox_Auto"`},
		"both":    {ja3, "HelloFirefox_Auto", ` -X "main.ja3=` + ja3 + `" -X "main.parrot=HelloFirefox_Auto"`},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := tlsFlags(newBuildMessage(map[string]interface{}{"ja3": test.ja3, "parrot": test.parrot}))
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("flags = %q, want %q", got, test.want)
			}
		})
	}
}

// TestTLSFlagsMissingArg verifies that a build parameter Mythic did not send is
// reported by name rather than silently ignored.
func TestTLSFlagsMissingArg(t *testing.T) {
	for _, name := range []string{"ja3", "parrot"} {
		params := map[string]interface{}{"ja3": "", "parrot": ""}
		delete(params, name)
		if _, err := tlsFlags(newBuildMessage(params)); err == nil || !strings.Contains(err.Error(), "'"+name+"' key") {
			t.Fatalf("missing %s: expected an error naming the key, got %v", name, err)
		}
	}
}

// TestTLSBuildParametersRegistered verifies that the payload type offers the
// two parameters under the names tlsFlags reads.
func TestTLSBuildParametersRegistered(t *testing.T) {
	payload, err := NewPayload()
	if err != nil {
		t.Fatal(err)
	}
	offered := make(map[string]bool)
	for _, param := range payload.BuildParameters {
		offered[param.Name] = true
	}
	if !offered["ja3"] || !offered["parrot"] {
		t.Fatalf("ja3 and parrot build parameters: got %v", offered)
	}
}

// TestBuildRefusesParrotOnPlaintextCallback verifies that Build reports a
// parrot it cannot honor. The Agent's parrot client always starts TLS, so a
// payload that calls back to http:// would be built but never check in.
func TestBuildRefusesParrotOnPlaintextCallback(t *testing.T) {
	msg := newBuildMessage(map[string]interface{}{
		"verbose": false, "debug": false, "arch": "amd64", "buildmode": "default", "httpClient": "go",
		"maxretry": "7", "padding": "4096", "garble": false, "ja3": "", "parrot": "HelloFirefox_Auto",
	})
	msg.C2Profiles[0].Parameters["callback_host"] = "http://example.com"

	// Without the check, Build goes on to contact Mythic and does not return.
	result := make(chan structs.PayloadBuildResponse, 1)
	go func() { result <- Build(context.Background(), msg) }()
	var resp structs.PayloadBuildResponse
	select {
	case resp = <-result:
	case <-time.After(5 * time.Second):
		t.Fatal("Build accepted a parrot with a plaintext callback host")
	}
	if resp.Success || !strings.Contains(resp.BuildStdErr, "'parrot'") || !strings.Contains(resp.BuildStdErr, "https://") {
		t.Fatalf("expected an error about the parrot and https://, got success=%t BuildStdErr=%q", resp.Success, resp.BuildStdErr)
	}

	// The same callback host without a parrot stays valid.
	msg.Parameters["parrot"] = ""
	if flags, err := tlsFlags(msg); err != nil || flags != "" {
		t.Fatalf("plaintext callback without a parrot: flags=%q err=%v", flags, err)
	}
}
