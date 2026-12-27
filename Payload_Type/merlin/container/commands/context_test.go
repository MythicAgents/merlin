package commands

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestRPCContextIsNeverDetached verifies that no code in the container creates its own context. Mythic v4 puts the
// operator's identity and permissions in the context it gives each handler, and refuses an RPC made without them. The
// compiler accepts any context, so this is the only check that catches a detached one before Mythic does.
func TestRPCContextIsNeverDetached(t *testing.T) {
	files := 0
	err := filepath.WalkDir("..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		files++
		set := gotoken.NewFileSet()
		file, err := parser.ParseFile(set, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if pkg, ok := selector.X.(*ast.Ident); ok && pkg.Name == "context" && (selector.Sel.Name == "Background" || selector.Sel.Name == "TODO") {
				t.Errorf("%s uses context.%s, use the context Mythic gave the handler", set.Position(node.Pos()), selector.Sel.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 40 {
		t.Fatalf("checked only %d files, expected the whole container", files)
	}
}
