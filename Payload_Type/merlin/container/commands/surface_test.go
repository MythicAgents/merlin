package commands

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestSurface verifies that the commands offered to Mythic match testdata/commands.txt. The Mythic 3.x and v4 release
// lines are published from separate branches and must offer an operator the same commands. When a change to a command is
// intended, update the file with the lines this test prints.
func TestSurface(t *testing.T) {
	var got []string
	for _, command := range Commands() {
		got = append(got, command.Name)
		for _, param := range command.CommandParameters {
			line := fmt.Sprintf("%s %s (%s) %s", command.Name, param.Name, param.CLIName, param.ParameterType)
			for _, group := range param.ParameterGroupInformation {
				line += fmt.Sprintf(" [%s required=%t]", group.GroupName, group.ParameterIsRequired)
			}
			got = append(got, line)
		}
	}

	data, err := os.ReadFile("testdata/commands.txt")
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.TrimSpace(string(data)); strings.Join(got, "\n") != want {
		t.Fatalf("commands differ from testdata/commands.txt, got:\n%s", strings.Join(got, "\n"))
	}
}
