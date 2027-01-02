package build

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestNativeBuildTagsSelectAgentTransport(t *testing.T) {
	for _, tc := range []struct {
		name, protocol, client, mode, transport, source string
		native                                          bool
	}{
		{"h2", "h2", "go", "default", "http2", "http2.go", true},
		{"h2c", "h2c", "go", "default", "http2", "http2.go", true},
		{"http3", "http3", "go", "default", "http3", "http3.go", true},
		{"http", "http", "go", "default", "http2", "http2_exclude.go", true},
		{"https", "https", "go", "default", "http3", "http3_exclude.go", true},
		{"ordinary_http", "", "go", "default", "http2", "http2_exclude.go", false},
		{"ordinary_winhttp_shared", "", "winhttp", "shared", "http2", "http2_exclude.go", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tags := nativeBuildTags(tc.native, tc.protocol, tc.client, tc.mode)
			if tc.mode == "shared" && !strings.Contains(tags, ",shared") {
				t.Fatalf("shared build tag missing from %q", tags)
			}
			if tc.client == "winhttp" && !strings.Contains(tags, ",winhttp") {
				t.Fatalf("winhttp build tag missing from %q", tags)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			pkg := "github.com/Ne0nd0g/merlin-agent/v2/http/" + tc.transport
			cmd := exec.CommandContext(ctx, "go", "-C", "../../../agent", "list", "-mod=readonly", tags, "-f", "{{.GoFiles}}", pkg)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("Go package selection failed for %q: %v: %s", tags, err, output)
			}
			if !strings.Contains(string(output), tc.source) {
				t.Fatalf("%s: builder tags %q select %s; expected %s", tc.protocol, tags, strings.TrimSpace(string(output)), tc.source)
			}
		})
	}
}

func TestNativeParameters(t *testing.T) {
	for _, tc := range []struct{ protocol, host string }{{"http", "http://example.com"}, {"https", "https://example.com"}, {"h2", "https://example.com"}, {"h2c", "http://example.com"}, {"http3", "https://example.com"}} {
		p := map[string]interface{}{"protocol": tc.protocol, "native_psk": "test-secret", "transforms": "jwe,gob-base", "authenticator": "opaque", "callback_host": tc.host, "callback_port": float64(443)}
		got, psk, transforms, auth, err := nativeParameters(p)
		if err != nil || got != tc.protocol || psk != "test-secret" || transforms != "jwe,gob-base" || auth != "opaque" {
			t.Fatalf("%s: %q %q %q %q: %v", tc.protocol, got, psk, transforms, auth, err)
		}
	}
}

func TestNativeParametersRejectInvalid(t *testing.T) {
	for key, value := range map[string]string{"protocol": "ftp", "native_psk": "secret\" -X main.debug=true", "transforms": "mythic,aes", "authenticator": "rsa", "callback_host": "http://example.com"} {
		p := map[string]interface{}{"protocol": "h2", "native_psk": "test-secret", "transforms": "jwe,gob-base", "authenticator": "opaque", "callback_host": "https://example.com", "callback_port": float64(443)}
		p[key] = value
		if _, _, _, _, err := nativeParameters(p); err == nil {
			t.Fatalf("accepted %s=%q", key, value)
		}
	}
}

func TestNativeProfileIsAdvertised(t *testing.T) {
	p, err := NewPayload()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(p.SupportedC2Profiles, ","), "merlin_c2") {
		t.Fatal("native profile missing")
	}
}

func TestBuildArgsHideLinkerSettings(t *testing.T) {
	args := []string{"build", "-ldflags", `-X "main.psk=secret"`, "main.go"}
	if strings.Contains(strings.Join(safeBuildArgs(args), " "), "secret") {
		t.Fatal("linker secret leaked")
	}
	if !strings.Contains(args[2], "secret") {
		t.Fatal("build command was modified")
	}
	if strings.Contains(redactBuildOutput("linker failed with secret", "secret"), "secret") {
		t.Fatal("compiler output leaked native PSK")
	}
}

func TestNativeAddressAndEncodingValidation(t *testing.T) {
	for _, host := range []string{"https://example.com:443", "https://example.com/path", "https://example.com/", "https://user@example.com", "https://example.com?q=x", "https://example.com#frag"} {
		p := map[string]interface{}{"protocol": "h2", "native_psk": "test-secret", "transforms": "jwe,gob-base", "authenticator": "opaque", "callback_host": host, "callback_port": float64(443)}
		if _, _, _, _, err := nativeParameters(p); err == nil {
			t.Fatalf("accepted callback_host %q", host)
		}
	}
	for _, port := range []float64{0, -1, 65536, 443.5} {
		p := map[string]interface{}{"protocol": "h2", "native_psk": "test-secret", "transforms": "jwe,gob-base", "authenticator": "opaque", "callback_host": "https://example.com", "callback_port": port}
		if _, _, _, _, err := nativeParameters(p); err == nil {
			t.Fatalf("accepted port %v", port)
		}
	}
	p := map[string]interface{}{"protocol": "h2", "native_psk": "test-secret", "transforms": "jwe,gob-base", "authenticator": "opaque", "callback_host": "https://[::1]", "callback_port": float64(443)}
	if _, _, _, _, err := nativeParameters(p); err != nil {
		t.Fatalf("IPv6 host rejected: %v", err)
	}
	p["transforms"] = "jwe,hex-byte"
	if _, _, _, _, err := nativeParameters(p); err == nil {
		t.Fatal("accepted transform chain without gob-base terminator")
	}
}

func TestNativeReservedPayloadIdentity(t *testing.T) {
	for _, name := range []string{"X-Mythic-Payload-UUID", "x-mythic-payload-uuid", " X-Mythic-Payload-UUID "} {
		p := map[string]interface{}{"protocol": "http", "native_psk": "test-only-key", "transforms": "jwe,gob-base", "authenticator": "opaque", "callback_host": "http://example.test", "callback_port": float64(8080), "headers": map[string]interface{}{name: "7baa04d5-fc99-4e6c-94d3-de3505790b0c"}}
		if _, _, _, _, err := nativeParameters(p); err == nil {
			t.Fatal("reserved build identity accepted as a custom header")
		}
	}
}
