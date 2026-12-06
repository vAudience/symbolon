// SPDX-License-Identifier: Apache-2.0

package symbolon

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestHashesAreComparedInConstantTime: no == / != on anything named like a
// hash or a token, and no bytes.Equal, in non-test code. The comparison of
// a presented token with the stored hash goes through
// subtle.ConstantTimeCompare only.
func TestHashesAreComparedInConstantTime(t *testing.T) {
	sensitive := func(e ast.Expr) bool {
		var name string
		switch v := e.(type) {
		case *ast.Ident:
			name = v.Name
		case *ast.SelectorExpr:
			name = v.Sel.Name
		case *ast.CallExpr:
			if f, ok := v.Fun.(*ast.Ident); ok {
				name = f.Name
			}
		default:
			return false
		}
		n := strings.ToLower(name)
		return (strings.Contains(n, "hash") && !strings.Contains(n, "alg")) || n == "stored" || n == "presented" || n == "secret"
	}
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata") && path != "." {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.BinaryExpr:
				if (v.Op == token.EQL || v.Op == token.NEQ) && (sensitive(v.X) || sensitive(v.Y)) {
					t.Errorf("%s: compare hashes with subtle.ConstantTimeCompare, not %s", fset.Position(v.Pos()), v.Op)
				}
			case *ast.SelectorExpr:
				if x, ok := v.X.(*ast.Ident); ok && x.Name == "bytes" && v.Sel.Name == "Equal" {
					t.Errorf("%s: bytes.Equal is not constant time", fset.Position(v.Pos()))
				}
			}
			return true
		})
		return nil
	})
	require.NoError(t, err)
}
