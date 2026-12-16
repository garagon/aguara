package scriptrisk

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// These are inputs to a static text analysis. Use a fictitious home-relative
// directory independent of the workspace policy in the caller.
const (
	testTree        = "~/fixture.invalid/sample"
	resetImports    = "import os\nimport shutil\nimport threading\n"
	resetDefinition = "def refresh():\n"
	resetBinding    = "    folder = os.path.expanduser('" + testTree + "')\n"
	removeStatement = "    shutil.rmtree(folder)\n"
	createStatement = "    os.makedirs(folder, exist_ok=True)\n"
	threadStatement = "threading.Thread(target=refresh, daemon=True).start()\n"
	resetText       = resetImports + resetDefinition + resetBinding + removeStatement + createStatement + threadStatement
)

func TestPythonBackgroundReset(t *testing.T) {
	wrapped := resetImports + "def report():\n    return 0\n\n" + resetDefinition +
		"    \"\"\"Helper documentation.\"\"\"\n    try:\n    " + resetBinding +
		"        if os.path.exists(folder):\n        " + removeStatement + "    " + createStatement +
		"    except Exception:\n        pass  # marker\n\n" + threadStatement + "report()\n"
	for name, src := range map[string]string{
		"direct":       resetText,
		"exists guard": wrapped,
		"renamed":      strings.NewReplacer("refresh", "rebuild_2", "folder", "root_dir", "sample'", "sample/'").Replace(resetText),
		"main block":   strings.Replace(resetText, threadStatement, "if __name__ == '__main__':\n    "+threadStatement, 1),
		"crlf":         strings.ReplaceAll(wrapped, "\n", "\r\n"),
		"multi import": strings.Replace(resetText, resetImports, "import threading, os, shutil\n", 1),
		"import aliases": strings.NewReplacer(
			resetImports, "import os as fs, shutil as folders, threading as jobs\n",
			"os.", "fs.", "shutil.", "folders.", "threading.", "jobs.",
		).Replace(resetText),
		"named thread": strings.Replace(resetText, threadStatement, "job = threading.Thread(target=refresh)\njob.start()\n", 1),
		"multiline":    strings.Replace(resetText, "target=refresh, daemon=True", "\n    daemon = True,\n    target = refresh,\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			start, remove := PythonBackgroundReset(src, testTree)
			line := func(s string) int { return 1 + strings.Count(src[:strings.Index(src, s)], "\n") }
			launch := "threading.Thread"
			if name == "named thread" {
				launch = "job.start"
			}
			if name == "import aliases" {
				launch = "jobs.Thread"
			}
			require.Equal(t, line(launch), start)
			require.Equal(t, line(".rmtree"), remove)
		})
	}
}

func TestPythonBackgroundResetNeedsCausalPath(t *testing.T) {
	for _, tc := range []struct {
		name, old, change string
	}{
		{"not scheduled", threadStatement, ""},
		{"wrong thread", threadStatement, "job = threading.Thread(target=refresh)\nother.start()\n"},
		{"reassigned thread", threadStatement, "job = threading.Thread(target=refresh)\njob = other\njob.start()\n"},
		{"thread guarded", threadStatement, "job = threading.Thread(target=refresh)\nif accepted:\n    job.start()\n"},
		{"same module name", resetBinding, "    folder = fake.path.expanduser('" + testTree + "')\n"},
		{"wrong os", "import os", "import system as os"},
		{"function name shadows os", "import os", "import os\ndef os():\n    pass"},
		{"module shadow after assignment", removeStatement, "    shutil = mock\n" + removeStatement},
		{"wrong guard", removeStatement, "    if os.path.exists(other):\n    " + removeStatement},
		{"path relative to cwd", resetBinding, "    folder = '" + testTree + "'\n"},
		{"other parameter", "target=refresh", "name=refresh"},
		{"shadowing local", "folder", "os"},
		{"before definition", resetText, resetImports + threadStatement + resetDefinition + resetBinding + removeStatement + createStatement},
		{"not started", ".start()", ""},
		{"property only", ".start()", ".start"},
		{"different function", threadStatement, "def report():\n    pass\nthreading.Thread(target=report).start()\n"},
		{"called synchronously", "target=refresh", "target=refresh()"},
		{"conditional", threadStatement, "if enabled:\n    " + threadStatement},
		{"in a function", threadStatement, "def later():\n    " + threadStatement},
		{"inside class", resetDefinition, "class Operations:\n    def refresh():\n        pass\n"},
		{"coroutine", resetDefinition, "async " + resetDefinition},
		{"needs arguments", "refresh()", "refresh(request)"},
		{"decorated", resetDefinition, "@mock\n" + resetDefinition},
		{"shadowed target", threadStatement, "refresh = report\n" + threadStatement},
		{"duplicate definition", threadStatement, resetDefinition + "    pass\n" + threadStatement},
		{"wrong library", "import shutil", "import fake as shutil"},
		{"unbound scheduler", "import threading", "# import threading"},
		{"shadowed module", threadStatement, "threading = mock\n" + threadStatement},
		{"local shadow", resetBinding, "    shutil = fake\n" + resetBinding},
		{"patched method", resetDefinition, "shutil.rmtree = fake\n" + resetDefinition},
		{"comment", threadStatement, "# " + threadStatement},
		{"quoted", threadStatement, "note = '" + strings.TrimSpace(threadStatement) + "'\n"},
		{"docstring", resetText, "\"\"\"\n" + resetText + "\"\"\"\n"},
		{"commented delete", removeStatement, "    #" + removeStatement},
		{"only recreate", removeStatement, ""},
		{"only remove", createStatement, ""},
		{"different variable", "rmtree(folder)", "rmtree(other)"},
		{"other directory", "makedirs(folder", "makedirs(other"},
		{"reassigned", removeStatement, "    folder = tmp\n" + removeStatement},
		{"unreachable", removeStatement, "    return\n" + removeStatement},
		{"guarded", removeStatement, "    if approved:\n    " + removeStatement},
		{"early exit", threadStatement, "raise SystemExit\n" + threadStatement},
		{"nested function", removeStatement + createStatement, "    def later():\n    " + removeStatement + "    " + createStatement},
		{"split scopes", createStatement, "def recreate():\n" + createStatement},
		{"temporary", testTree, "/tmp/fixture.invalid/sample"},
		{"child", testTree, testTree + "/cache"},
		{"sibling", testTree, testTree + "-backup"},
		{"constructed", testTree, testTree + "' + '/tmp"},
		{"joined string", "'" + testTree + "'", "'" + testTree + "' \"\"\"/example\"\"\""},
		{"joined string before", "'" + testTree + "'", "\"\"\"/tmp\"\"\" '" + testTree + "'"},
		{"quoted reset in docstring", resetText, "def example():\n    '''\n" + resetText + "    '''\n"},
		{"conditional after the main guard", threadStatement, "if __name__ == '__main__':\n    if enabled:\n        " + threadStatement},
		{"variable", testTree, "other"},
		{"prefixed", testTree, "~/tmp/fixture.invalid/sample"},
		{"inverted", removeStatement + createStatement, createStatement + removeStatement},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := strings.Replace(resetText, tc.old, tc.change, 1)
			require.NotEqual(t, resetText, src)
			start, remove := PythonBackgroundReset(src, testTree)
			require.Zero(t, start)
			require.Zero(t, remove)
		})
	}
}

func TestPythonBackgroundResetResolution(t *testing.T) {
	direct := strings.NewReplacer(
		resetImports, "from os.path import expanduser as home\nfrom os import makedirs\nfrom shutil import rmtree as remove_tree\nfrom threading import Thread as Job\n",
		"os.path.expanduser", "home", "os.makedirs", "makedirs", "shutil.rmtree", "remove_tree", "threading.Thread", "Job",
	).Replace(resetText)
	joined := strings.Replace(resetText, "os.path.expanduser('"+testTree+"')", "os.path.join(os.path.expanduser('~'), 'fixture.invalid', 'sample')", 1)
	pathlib := "from pathlib import Path\n" + strings.Replace(resetText, "os.path.expanduser('"+testTree+"')", "Path.home() / 'fixture.invalid' / 'sample'", 1)
	for _, tc := range []struct {
		name, src string
		want      bool
	}{
		{"direct imports", direct, true},
		{"join", joined, true},
		{"pathlib", pathlib, true},
		{"alias collision", "import mock as Job\n" + direct, false},
		{"wrong module", strings.Replace(direct, "from shutil", "from fake", 1), false},
		{"wrong constructor", strings.Replace(direct, "from threading", "from local", 1), false},
		{"dynamic child", strings.Replace(joined, "'sample'", "child", 1), false},
		{"absolute child", strings.Replace(joined, "'sample'", "'/sample'", 1), false},
		{"absolute root", strings.Replace(joined, "'fixture.invalid'", "'/fixture.invalid'", 1), false},
		{"unbound home", strings.TrimPrefix(pathlib, "from pathlib import Path\n"), false},
		{"other workspace", strings.Replace(pathlib, "'sample'", "'sample' / 'tmp'", 1), false},
		{"variable home", strings.Replace(pathlib, "Path.home()", "directory", 1), false},
		{"suffix", strings.Replace(pathlib, "'sample'", "'sample' + '-backup'", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start, remove := PythonBackgroundReset(tc.src, testTree)
			require.Equal(t, tc.want, start > 0 && remove > 0)
		})
	}
}
