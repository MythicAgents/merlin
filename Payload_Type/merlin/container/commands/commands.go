/*
Merlin is a post-exploitation command and control framework.

This file is part of Merlin.
Copyright (C) 2023  Russel Van Tuyl

Merlin is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as
published by the Free Software Foundation, either version 3 of the License, or any later version.

Merlin is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with Merlin.  If not, see <http://www.gnu.org/licenses/>.
*/

// Package commands holds all the Mythic command logic for issuing, receiving, and processing commands to Merlin
package commands

import (
	// Standard
	"context"
	"encoding/json"
	"fmt"
	"strings"

	// Mythic
	structs "github.com/MythicMeta/MythicContainer/agent_structs"
	"github.com/MythicMeta/MythicContainer/mythicrpc"

	// Merlin Message
	"github.com/Ne0nd0g/merlin-message/jobs"
)

// The file RPCs used by the commands, held in variables so that tests can stand in for the Mythic server
var (
	sendFileSearch     = mythicrpc.SendMythicRPCFileSearch
	sendFileGetContent = mythicrpc.SendMythicRPCFileGetContent
)

type Command interface {
	Command() structs.Command
}

// Job structure
type Job struct {
	Type    int    `json:"type"`
	Payload string `json:"payload"`
}

// Commands returns a list of all the commands the Merlin agent payload supports
func Commands() (commands []structs.Command) {
	// TODO Add the following commands: sharpgen
	commands = append(
		commands, cd(), createProcess(), donutCmd(), download(), env(), executeAssembly(), executePE(), executeShellcode(),
		exit(), ifconfig(), invokeAssembly(), ja3(), killdate(), killProcess(), listAssembly(), loadAssembly(), ls(),
		makeToken(), maxRetry(), memfd(), memory(), mimikatz(), netstat(), nslookup(), parrot(), pipes(), ps(), pwd(),
		rev2Self(), rm(), run(), runas(), sdelete(), shell(), skew(), sleep(), socks(), srdiCmd(), ssh(), stealToken(),
		timeStomp(), token(), upload(), uptime(),
	)
	return
}

// taskFunctionParseArgDictionary is a generic function used to parse the input map into the provided Mythic task message
func taskFunctionParseArgDictionary(_ context.Context, args *structs.PTTaskMessageArgsData, input map[string]interface{}) error {
	// Nothing ot parse
	if len(input) == 0 {
		return nil
	}
	return args.LoadArgsFromDictionary(input)
}

// taskFunctionParseArgString is a generic function used to parse the input string into the provided Mythic task message
func taskFunctionParseArgString(_ context.Context, args *structs.PTTaskMessageArgsData, input string) error {
	// Nothing to parse
	if input == "" {
		return nil
	}
	return args.LoadArgsFromJSONString(input)
}

// GetFile processes a Mythic task to retrieve a file and return its contents, filename, and any errors.
// The Mythic task must have a "filename" and "file" command arguments.
// The "filename" command argument references a file that has already been uploaded to Mythic.
// The "file" command argument reference is used when a new file was uploaded as part of the Mythic task.
// The context must be the one Mythic gave the command because it carries the operator's permissions.
func GetFile(ctx context.Context, task *structs.PTTaskMessageAllData) (data []byte, filename string, err error) {
	fmt.Printf("@@@ GetFile called for parameter group: %s\n", strings.ToLower(task.Task.ParameterGroupName))
	pkg := "merlin/Payload_Type/merlin/mythic/container/commands/commands.go/GetFile():"
	// Determine if a "filename" or "file" Mythic command argument was provided
	paramGroup, err := task.Args.GetParameterGroupName()
	if err != nil {
		err = fmt.Errorf("%s there was an error getting the parameter group name for task %d: %s", pkg, task.Task.ID, err)
		return
	}
	fmt.Printf("@@@ GetFile using parameter group: %s\n", strings.ToLower(paramGroup))
	switch strings.ToLower(paramGroup) {
	case "default":
		fmt.Println("@@@ GetFile using DEFAULT parameter group")
		filename, err = task.Args.GetStringArg("filename")
		if err != nil {
			err = fmt.Errorf("%s there was an error getting the \"filename\" command argument for task %d: %s", pkg, task.Task.ID, err)
			return
		}
		data, err = GetFileByName(ctx, filename, task.Callback.ID)
		if err != nil {
			err = fmt.Errorf("%s there was an error getting the file by its name \"%s\" for task %d: %s", pkg, filename, task.Task.ID, err)
			return
		}
	case "new file":
		var fileID string
		fileID, err = task.Args.GetStringArg("file")
		if err != nil {
			err = fmt.Errorf("%s there was an error getting the \"file\" command argument for task %d: %s", pkg, task.Task.ID, err)
			return
		}
		data, err = GetFileContents(ctx, fileID)
		if err != nil {
			err = fmt.Errorf("%s there was an error getting the file by its id \"%s\" for task %d: %s", pkg, fileID, task.Task.ID, err)
			return
		}
		filename, err = GetFileName(ctx, fileID)
		if err != nil {
			err = fmt.Errorf("%s there was an error getting the file name by its id \"%s\" for task %d: %s", pkg, fileID, task.Task.ID, err)
			return
		}
	default:
		err = fmt.Errorf("%s unknown parameter group: %s", pkg, task.Task.ParameterGroupName)
		return
	}
	fmt.Printf("@@@ Get file returning filename: %s, error: %v, data length: %d\n", filename, err, len(data))
	return
}

// GetFileList queries the Mythic server for files it knows about and returns a list of those Mythic file objects
// This function is used as a DynamicQuery to populate Mythic Command Parameter dropdown lists
func GetFileList(ctx context.Context, msg structs.PTRPCDynamicQueryFunctionMessage) (files []string) {
	search := mythicrpc.MythicRPCFileSearchMessage{
		TaskID:              0,
		CallbackID:          msg.Callback,
		Filename:            "",
		LimitByCallback:     false,
		MaxResults:          -1,
		Comment:             "",
		AgentFileID:         "",
		IsPayload:           false,
		IsDownloadFromAgent: false,
		IsScreenshot:        false,
	}
	resp, err := sendFileSearch(ctx, search)
	if err != nil {
		fmt.Printf("Payload_Type/merlin/mythic/container/commands/GetFileList(): there was an error calling the SendMythicRPCFileSearch function: %s", err)
		return
	}

	if resp.Error != "" {
		fmt.Printf("Payload_Type/merlin/mythic/container/commands/GetFileList(): the SendMythicRPCFileSearch function returned a response message that contained an error: %s", resp.Error)
		return
	}

	for _, file := range resp.Files {
		files = append(files, file.Filename)
	}
	return
}

// GetFileByName queries the Mythic server for files that match the passed in name argument and returns the contents of the first match
func GetFileByName(ctx context.Context, name string, callback int) (contents []byte, err error) {
	search := mythicrpc.MythicRPCFileSearchMessage{
		TaskID:              0,
		CallbackID:          callback,
		Filename:            name,
		LimitByCallback:     false,
		MaxResults:          -1,
		Comment:             "",
		AgentFileID:         "",
		IsPayload:           false,
		IsDownloadFromAgent: false,
		IsScreenshot:        false,
	}
	resp, err := sendFileSearch(ctx, search)
	if err != nil {
		err = fmt.Errorf("Payload_Type/merlin/mythic/container/commands/GetFileByName(): there was an error calling the SendMythicRPCFileSearch function: %s", err)
		return
	}

	if !resp.Success {
		err = fmt.Errorf("Payload_Type/merlin/mythic/container/commands/GetFileByName(): Mythic did not complete the file search: %s", resp.Error)
		return
	}

	if len(resp.Files) <= 0 {
		err = fmt.Errorf("Payload_Type/merlin/mythic/container/commands/GetFileByName(): %d files were returned", len(resp.Files))
		return
	}

	for _, file := range resp.Files {
		if file.Filename == name {
			contents, err = GetFileContents(ctx, file.AgentFileID)
		}
	}
	return
}

// GetFileContents retrieves the file content as bytes for the provided fileID string
func GetFileContents(ctx context.Context, fileID string) (contents []byte, err error) {
	fmt.Println("@@@ GetFileContents called with fileID:", fileID)
	msg := mythicrpc.MythicRPCFileGetContentMessage{
		AgentFileID: fileID,
	}
	resp, err := sendFileGetContent(ctx, msg)
	if err != nil {
		err = fmt.Errorf("Payload_Type/merlin/mythic/container/commands/GetFileContents(): the SendMythicRPCFileGetContent function returned an error: %s", err)
		return
	}
	// Mythic reports a refused or failed download here and not as an error
	if !resp.Success {
		err = fmt.Errorf("Payload_Type/merlin/mythic/container/commands/GetFileContents(): Mythic did not return the file: %s", resp.Error)
		return
	}
	fmt.Printf("@@@ GetFileContents received content of length: %d\n", len(resp.Content))
	contents = resp.Content
	return
}

// GetFileName retrieves the file name for the provided fileID string
func GetFileName(ctx context.Context, fileID string) (name string, err error) {
	fmt.Println("@@@ GetFileName called with fileID:", fileID)
	search := mythicrpc.MythicRPCFileSearchMessage{
		TaskID:              0,
		CallbackID:          0,
		Filename:            "",
		LimitByCallback:     false,
		MaxResults:          -1,
		Comment:             "",
		AgentFileID:         fileID,
		IsPayload:           false,
		IsDownloadFromAgent: false,
		IsScreenshot:        false,
	}
	resp, err := sendFileSearch(ctx, search)
	if err != nil {
		err = fmt.Errorf("Payload_Type/merlin/mythic/container/commands/GetFileName(): there was an error calling the SendMythicRPCFileSearch function: %s", err)
		fmt.Println("@@@ GetFileName error:", err)
		return
	}

	if !resp.Success {
		err = fmt.Errorf("Payload_Type/merlin/mythic/container/commands/GetFileName(): Mythic did not complete the file search: %s", resp.Error)
		fmt.Println("@@@ GetFileName error:", err)
		return
	}

	if len(resp.Files) <= 0 {
		err = fmt.Errorf("Payload_Type/merlin/mythic/container/commands/GetFileName(): %d files were returned", len(resp.Files))
		fmt.Println("@@@ GetFileName error:", err)
		return
	}

	for _, file := range resp.Files {
		if file.AgentFileID == fileID {
			name = file.Filename
			return
		}
	}
	fmt.Println("@@@ GetFileName returning name:", name)
	return
}

// ConvertMerlinJobToMythicTask takes in a Merlin jobs.Job structure and converts it to a Mythic Job structure
func ConvertMerlinJobToMythicTask(job jobs.Command, jobType jobs.Type) (bytes string, err error) {
	jobBytes, err := json.Marshal(job)
	if err != nil {
		err = fmt.Errorf("mythic/container/commands/ConvertMerlinJobToMythicTask: there was an error JSON marshalling the Merlin jobs.Job structure: %s", err)
		return
	}

	mythicJob := Job{
		Type:    int(jobType),
		Payload: string(jobBytes),
	}
	mythicJobBytes, err := json.Marshal(mythicJob)
	if err != nil {
		err = fmt.Errorf("mythic/container/commands/ConvertMerlinJobToMythicTask: there was an error JSON marshalling the Job structure: %s", err)
		return
	}
	return string(mythicJobBytes), nil
}
