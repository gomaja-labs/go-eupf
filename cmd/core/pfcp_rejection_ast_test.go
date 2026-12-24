// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the go-eupf authors

package core

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Only the success path may bypass rejectEstablishment. Require its Cause
// inline so a variable, an IE slice or a second call cannot hide a rejection.
func TestEstablishmentConstructor(t *testing.T) {
	fset := token.NewFileSet()
	var accepted, rejected int
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			var name string
			if fn, ok := decl.(*ast.FuncDecl); ok {
				name = fn.Name.Name
			}
			var allowed token.Pos
			for n := range ast.Preorder(decl) {
				switch x := n.(type) {
				case *ast.CallExpr:
					switch rejectionName(x.Fun) {
					case "NewSessionEstablishmentResponse":
						switch {
						case name == "rejectEstablishment":
							rejected++
						case name == "HandlePfcpSessionEstablishmentRequest" && explicitAcceptance(x):
							accepted++
						default:
							continue
						}
						allowed = x.Fun.End()
					}
				case *ast.CaseClause:
					// The metrics type switch reads the final cause. Permit
					// only the case type, never a constructor in its body.
					if name == "observeProcessing" && len(x.List) == 1 {
						if ptr, ok := x.List[0].(*ast.StarExpr); ok && rejectionName(ptr.X) == "SessionEstablishmentResponse" {
							allowed = ptr.End()
						}
					}
				case *ast.AssignStmt:
					for _, lhs := range x.Lhs {
						if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Cause" {
							t.Errorf("%s: do not replace the Cause of a built response", fset.Position(lhs.Pos()))
						}
					}
				case *ast.Ident:
					// Check every reference, so an alias, a declaration, a literal
					// or an untyped message cannot bypass the guard.
					switch x.Name {
					case "NewSessionEstablishmentResponse":
						if x.End() != allowed {
							t.Errorf("%s: construct rejected responses through rejectEstablishment", fset.Position(x.Pos()))
						}
					case "SessionEstablishmentResponse":
						if x.End() != allowed {
							t.Errorf("%s: use rejectEstablishment instead of the response type", fset.Position(x.Pos()))
						}
					case "Generic", "NewGeneric", "NewHeader":
						if name != "bundleHeaderNegotiated" {
							t.Errorf("%s: use a typed constructor instead of a generic message", fset.Position(x.Pos()))
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if accepted != 1 || rejected != 1 {
		t.Errorf("want one explicit acceptance and one rejection constructor, got %d and %d", accepted, rejected)
	}
}

func rejectionName(expr ast.Expr) string {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	}
	return ""
}

func explicitAcceptance(call *ast.CallExpr) bool {
	if len(call.Args) != 5 || call.Ellipsis.IsValid() {
		return false
	}
	cause, ok := call.Args[3].(*ast.CallExpr)
	return ok && rejectionName(cause.Fun) == "NewCause" && len(cause.Args) == 1 &&
		rejectionName(cause.Args[0]) == "CauseRequestAccepted"
}
