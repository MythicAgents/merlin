package commands

import (
	"context"
	"errors"
	"strings"
	"testing"

	structs "github.com/MythicMeta/MythicContainer/agent_structs"
	"github.com/MythicMeta/MythicContainer/mythicrpc"
)

// operatorKey marks the context a test hands to a command, as Mythic does with the operator's identity
type operatorKey struct{}

// useFileRPCs replaces the two file RPCs for one test and fails it if either is called without the operator's context
func useFileRPCs(t *testing.T, search *mythicrpc.MythicRPCFileSearchMessageResponse, content *mythicrpc.MythicRPCFileGetContentMessageResponse, err error) context.Context {
	t.Helper()
	originalSearch, originalContent := sendFileSearch, sendFileGetContent
	t.Cleanup(func() { sendFileSearch, sendFileGetContent = originalSearch, originalContent })

	check := func(ctx context.Context) {
		if ctx.Value(operatorKey{}) != "operator" {
			t.Error("a file RPC lost the context Mythic provided")
		}
	}
	sendFileSearch = func(ctx context.Context, _ mythicrpc.MythicRPCFileSearchMessage) (*mythicrpc.MythicRPCFileSearchMessageResponse, error) {
		check(ctx)
		return search, err
	}
	sendFileGetContent = func(ctx context.Context, _ mythicrpc.MythicRPCFileGetContentMessage) (*mythicrpc.MythicRPCFileGetContentMessageResponse, error) {
		check(ctx)
		return content, err
	}
	return context.WithValue(context.Background(), operatorKey{}, "operator")
}

// uploadTask returns an upload task that names a file already in Mythic ("Default") or a new one ("New File")
func uploadTask(t *testing.T, group string) *structs.PTTaskMessageAllData {
	t.Helper()
	args := map[string]interface{}{"path": `C:\tool.exe`}
	if group == "Default" {
		args["filename"] = "tool.exe"
	} else {
		args["file"] = "file-id"
	}
	task := newTaskWithArgs(t, upload(), "upload", args)
	task.Task.ParameterGroupName = group
	return task
}

// TestFileContentReachesTask verifies that both ways of choosing a file task the agent with the file's content, using the
// context Mythic provided
func TestFileContentReachesTask(t *testing.T) {
	for _, group := range []string{"Default", "New File"} {
		t.Run(group, func(t *testing.T) {
			ctx := useFileRPCs(t,
				&mythicrpc.MythicRPCFileSearchMessageResponse{Success: true, Files: []mythicrpc.FileData{{AgentFileID: "file-id", Filename: "tool.exe"}}},
				&mythicrpc.MythicRPCFileGetContentMessageResponse{Success: true, Content: []byte("content")}, nil)
			task := uploadTask(t, group)
			if resp := uploadCreateTask(ctx, task); !resp.Success {
				t.Fatalf("upload failed: %s", resp.Error)
			}
			final, err := task.Args.GetFinalArgs()
			if err != nil {
				t.Fatal(err)
			}
			// Base64 of "content"
			if !strings.Contains(final, "Y29udGVudA==") {
				t.Fatalf("the task does not carry the file: %s", final)
			}
		})
	}
}

// TestFileRefusalReachesOperator verifies that a file Mythic refuses or fails to return is an error. Mythic reports a
// refusal in the response and not as a Go error, so an unchecked one tasked the agent with an empty file.
func TestFileRefusalReachesOperator(t *testing.T) {
	found := &mythicrpc.MythicRPCFileSearchMessageResponse{Success: true, Files: []mythicrpc.FileData{{AgentFileID: "file-id", Filename: "tool.exe"}}}
	for name, test := range map[string]struct {
		group   string
		search  *mythicrpc.MythicRPCFileSearchMessageResponse
		content *mythicrpc.MythicRPCFileGetContentMessageResponse
		err     error
	}{
		"search refused":            {"Default", &mythicrpc.MythicRPCFileSearchMessageResponse{Error: "missing scope"}, nil, nil},
		"content refused":           {"Default", found, &mythicrpc.MythicRPCFileGetContentMessageResponse{Error: "missing scope"}, nil},
		"content refused, new file": {"New File", found, &mythicrpc.MythicRPCFileGetContentMessageResponse{Error: "missing scope"}, nil},
		"search failed":             {"Default", nil, nil, errors.New("missing scope")},
		"content failed, new file":  {"New File", nil, nil, errors.New("missing scope")},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := useFileRPCs(t, test.search, test.content, test.err)
			resp := uploadCreateTask(ctx, uploadTask(t, test.group))
			if resp.Success || !strings.Contains(resp.Error, "missing scope") {
				t.Fatalf("expected Mythic's reason, got success=%t error=%q", resp.Success, resp.Error)
			}
		})
	}
}
