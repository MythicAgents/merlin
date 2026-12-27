package commands

import (
	"context"
	"encoding/json"
	"testing"

	structs "github.com/MythicMeta/MythicContainer/agent_structs"
	"github.com/Ne0nd0g/merlin-message/jobs"
)

// TestParrotEmptyValueReachesAgent verifies that an operator can clear a parrot
// from Mythic. The parameter is required and has a default, so an empty value
// must pass the container library's required check and must not become the
// default. Mythic sends the value as JSON for a typed command, and as a
// dictionary from the task dialog.
func TestParrotEmptyValueReachesAgent(t *testing.T) {
	command := parrot()
	for name, parse := range map[string]func(*structs.PTTaskMessageArgsData) error{
		"typed": func(args *structs.PTTaskMessageArgsData) error {
			return command.TaskFunctionParseArgString(context.Background(), args, `{"client": ""}`)
		},
		"dialog": func(args *structs.PTTaskMessageArgsData) error {
			return command.TaskFunctionParseArgDictionary(context.Background(), args, map[string]interface{}{"client": ""})
		},
	} {
		t.Run(name, func(t *testing.T) {
			args, err := structs.GenerateArgsData(command.CommandParameters, structs.PTTaskMessageAllData{})
			if err != nil {
				t.Fatal(err)
			}
			if err = parse(&args); err != nil {
				t.Fatal(err)
			}
			if ok, err := args.VerifyRequiredArgsHaveValues(); !ok || err != nil {
				t.Fatalf("empty client refused: ok=%t err=%v", ok, err)
			}
			task := structs.PTTaskMessageAllData{Args: args}
			task.Task.CommandName = command.Name
			if resp := command.TaskFunctionCreateTasking(context.Background(), &task); !resp.Success {
				t.Fatalf("tasking failed: %s", resp.Error)
			}
			final, err := task.Args.GetFinalArgs()
			if err != nil {
				t.Fatal(err)
			}
			var sent struct {
				Payload string `json:"payload"`
			}
			if err = json.Unmarshal([]byte(final), &sent); err != nil {
				t.Fatal(err)
			}
			var job jobs.Command
			if err = json.Unmarshal([]byte(sent.Payload), &job); err != nil {
				t.Fatal(err)
			}
			if job.Command != "parrot" || len(job.Args) != 1 || job.Args[0] != "" {
				t.Fatalf("agent was tasked with %q %q, want an empty parrot", job.Command, job.Args)
			}
		})
	}
}
