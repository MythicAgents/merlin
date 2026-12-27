package build

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	structs "github.com/MythicMeta/MythicContainer/agent_structs"
	"github.com/MythicMeta/MythicContainer/mythicrpc"
)

// TestBuildMetadata verifies the architecture and format reported for each operating system and build mode. Mythic v4
// uses them to decide which wrappers accept the payload. The operating system names are the ones Build passes to Go.
func TestBuildMetadata(t *testing.T) {
	formats := map[string]map[string]structs.PayloadBuildFormat{
		"windows": {"default": "exe", "shared": "dll", "raw": "shellcode"},
		"darwin":  {"default": "macho", "shared": "dylib", "raw": "dylib"},
		"linux":   {"default": "elf", "shared": "so", "raw": "so"},
		"freebsd": {"default": "elf", "shared": "so", "raw": "so"},
		"openbsd": {"default": "elf", "shared": "so", "raw": "so"},
		"solaris": {"default": "elf", "shared": "so", "raw": "so"},
	}
	arches := map[string]structs.PayloadBuildArchitecture{"amd64": "x64", "386": "x86", "arm": "arm", "arm64": "arm64"}
	for goos, modes := range formats {
		for mode, format := range modes {
			for goarch, arch := range arches {
				got := buildMetadata(goos, goarch, mode)
				if got == nil || got.Architecture != arch || got.Format != format {
					t.Errorf("%s/%s %s: got %+v, want %s %s", goos, goarch, mode, got, arch, format)
				}
			}
			// Mythic has no value for MIPS
			for _, goarch := range []string{"mips", "mips64"} {
				if got := buildMetadata(goos, goarch, mode); got != nil {
					t.Errorf("%s/%s %s: got %+v, want none", goos, goarch, mode, got)
				}
			}
		}
	}
}

// TestRPCBuildStep verifies that a build step update carries the context Mythic gave the build, and that a failed or
// refused update does not stop it. The RPC returns no response when it fails, which used to crash the container.
func TestRPCBuildStep(t *testing.T) {
	type key struct{}
	ctx := context.WithValue(context.Background(), key{}, "operator")
	original := sendBuildStep
	defer func() { sendBuildStep = original }()

	for name, reply := range map[string]struct {
		resp *mythicrpc.MythicRPCPayloadUpdateBuildStepMessageResponse
		err  error
		want string
	}{
		// Mythic v4.0.0rc10 and 3.4 answer an accepted update with Success false and no error
		"accepted": {&mythicrpc.MythicRPCPayloadUpdateBuildStepMessageResponse{}, nil, ""},
		"reported": {&mythicrpc.MythicRPCPayloadUpdateBuildStepMessageResponse{Success: true}, nil, ""},
		"refused":  {&mythicrpc.MythicRPCPayloadUpdateBuildStepMessageResponse{Error: "missing scope"}, nil, "missing scope"},
		"failed":   {nil, errors.New("rpc response timed out"), "rpc response timed out"},
	} {
		t.Run(name, func(t *testing.T) {
			var step string
			sendBuildStep = func(got context.Context, msg mythicrpc.MythicRPCPayloadUpdateBuildStepMessage) (*mythicrpc.MythicRPCPayloadUpdateBuildStepMessageResponse, error) {
				if got.Value(key{}) != "operator" {
					t.Error("the build step update lost the context Mythic provided")
				}
				step = msg.StepName
				return reply.resp, reply.err
			}
			updateBuildStep(ctx, mythicrpc.MythicRPCPayloadUpdateBuildStepMessage{StepName: "Configuring"})
			if step != "Configuring" {
				t.Fatalf("sent step %q, want Configuring", step)
			}
			err := buildStepError(reply.resp, reply.err)
			if (err != nil) != (reply.want != "") || err != nil && err.Error() != reply.want {
				t.Fatalf("error = %v, want %q", err, reply.want)
			}
		})
	}
}

// TestSurface verifies that the build options and steps offered to Mythic match testdata/payload.txt. The Mythic 3.x and
// v4 release lines are published from separate branches and must offer an operator the same options. When a change is
// intended, update the file with the lines this test prints.
func TestSurface(t *testing.T) {
	payload, err := NewPayload()
	if err != nil {
		t.Fatal(err)
	}
	got := []string{fmt.Sprintf("%s %v %v", payload.Name, payload.SupportedOS, payload.SupportedC2Profiles)}
	for _, param := range payload.BuildParameters {
		got = append(got, fmt.Sprintf("option %s %s required=%t default=%v choices=%d", param.Name, param.ParameterType, param.Required, param.DefaultValue, len(param.Choices)))
	}
	for _, step := range payload.BuildSteps {
		got = append(got, "step "+step.Name)
	}

	data, err := os.ReadFile("testdata/payload.txt")
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.TrimSpace(string(data)); strings.Join(got, "\n") != want {
		t.Fatalf("the payload differs from testdata/payload.txt, got:\n%s", strings.Join(got, "\n"))
	}
}
