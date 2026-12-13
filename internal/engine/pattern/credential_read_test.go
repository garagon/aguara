package pattern_test

import (
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/engine/pattern"
	"github.com/garagon/aguara/internal/rules"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

const credentialReadID = "SC-EX-001"

func TestPythonCredentialReadConfig(t *testing.T) {
	const example = `from .compat import (configparser, parse)
class Settings:
    def __init__(self, path=None):
        if path is None:
            path = os.path.join(os.path.expanduser("~"), ".pypirc")
        self.filename = path
    def load(self):
        if os.path.exists(self.filename):
            parser = configparser.RawConfigParser()
            parser.read(self.filename)
    def update(self):
        parser = configparser.RawConfigParser()
        name = self.filename
        parser.read(name)
        with open(name, 'w') as out:
            parser.write(out)
`
	const reader = "import configparser\nparser = configparser.ConfigParser()\n"
	const other = `class Other:
    def load(self):
        parser = configparser.ConfigParser()
        parser.read(self.filename)
`
	m := builtinRulesMatcher(t)
	for _, tc := range []struct {
		name, source string
		lines        []int
	}{
		{"constructor field", example, []int{10, 14}},
		{"different class", example + other, []int{10, 14}},
		{"different receiver", strings.ReplaceAll(example, "parser.read(", "other.read("), nil},
		{"overwritten field", strings.ReplaceAll(example, "self.filename = path", "self.filename = path\n        self.filename = 'public.ini'"), nil},
		{"local override", strings.Replace(example, "parser.read(self.filename)", "self.filename = 'public.ini'\n            parser.read(self.filename)", 1), []int{15}},
		{"literal", reader + `parser.read(".pypirc")`, []int{3}},
		{"filename keyword", reader + `parser.read(filenames=".my.cnf")`, []int{3}},
		{"filename list", reader + `parser.read(["public.ini", ".pgpass"])`, []int{3}},
		{"module alias", "import configparser as ini\nini.ConfigParser().read('.my.cnf')", []int{2}},
		{"import alias", "from configparser import ConfigParser as Ini\ncfg = Ini()\ncfg.read('.pypirc')", []int{3}},
		{"overwritten parser", reader + "parser = Widget()\nparser.read('.pypirc')", nil},
		{"other parser", "import viewer as configparser\nparser = configparser.ConfigParser()\nparser.read('.pypirc')", nil},
		{"other import", "from viewer import ConfigParser\nConfigParser().read('.pypirc')", nil},
		{"not open", reader + `configparser.open(".pypirc")`, nil},
		{"different API", reader + `parser.read_string(".pypirc")`, nil},
		{"not the file operand", reader + `parser.read("public.ini", encoding=".env")`, nil},
		{"attribute name only", reader + `other.parser.read(".pgpass")`, nil},
		{"exists only", reader + `parser.read("ok" if Path(".env").exists() else "no")`, nil},
		{"open field", strings.Replace(example, "parser.read(self.filename)", "open(self.filename).read()", 1), []int{10, 14}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits, err := m.Analyze(t.Context(), &scanner.Target{RelPath: "helper.py", Content: []byte(tc.source)})
			require.NoError(t, err)
			var lines []int
			for _, h := range hits {
				if h.RuleID == credentialReadID {
					lines = append(lines, h.Line)
					require.Equal(t, types.SeverityCritical, h.Severity)
				}
			}
			require.ElementsMatch(t, tc.lines, lines)
		})
	}
}

func TestPythonCredentialRead(t *testing.T) {
	const (
		home = `Path.home() / ".kube/config"`
		read = `cfg = open(` + home + `).read()`
	)
	m := builtinRulesMatcher(t)
	for _, tc := range []struct {
		name, src string
		lines     []int
	}{
		{"builtin", read, []int{1}},
		{"with default mode", `with open(os.path.expanduser("~/.ssh/id_rsa")) as f:`, []int{1}},
		{"read update", `with open(".git-credentials", mode="r+") as f:`, []int{1}},
		{"keyword path", `fp = open(mode="rb", file=".npmrc")`, []int{1}},
		{"path value and read mode", `open(Path(".env"), "rb").read()`, []int{1}},
		{"nonliteral mode with read", `open(".env", read_flags).read()`, []int{1}},
		{"builtins", `builtins.open(".env").read()`, []int{1}},
		{"codec reader", `codecs.open(".env", "r", "utf-8").read()`, []int{1}},
		{"binary reader", `gzip.open("private-key.pem.gz", "rb").read()`, []int{1}},
		{"os read flag", `fd = os.open(".git-credentials", os.O_RDONLY | os.O_CLOEXEC)`, []int{1}},
		{"os read write", `fd = os.open(".pgpass", flags=os.O_RDWR, mode=0o600)`, []int{1}},
		{"os write flag", `fd = os.open(".pgpass", os.O_WRONLY | os.O_CREAT)`, nil},
		{"os unknown flag", `fd = os.open(".pgpass", flags)`, nil},
		{"typed path", "cfg: Path = Path.home() / '.kube/config'\nraw = cfg.read_bytes()", []int{2}},
		{"typed string", "cfg: str = '.env'\nopen(cfg).read()", []int{2}},
		{"open after join", `open(os.path.join(home, ".ssh", "id_ed25519"), mode="rb").read()`, []int{1}},
		{"explicit line join", "cfg = open(\\\n   '.env', 'r').read()", []int{1}},
		{"nested multiline receiver", "data = (\n    Path.home() / '.kube/config'\n).read_text()", []int{3}},
		{"file object", `data = io.open("/home/a/.pypirc", "r", encoding="utf-8").read()`, []int{1}},
		{"path read", `cfg = (` + home + `).read_text(encoding="utf-8")`, []int{1}},
		{"path open", `value = (` + home + `).open("rb").read()`, []int{1}},
		{"path join", `cfg = Path.home().joinpath(".aws", "credentials").read_bytes()`, []int{1}},
		{"adjacent file", `cfg = (Path(__file__).resolve().parent / ".env").read_text()`, []int{1}},
		{"adjacent via parent", "folder = Path(__file__).parent\nfolder.joinpath('.env').read_text()", []int{2}},
		{"adjacent via parents", `(Path(__file__).resolve().parents[1] / ".env").read_bytes()`, []int{1}},
		{"unrelated parents", `(obj.parents[1] / ".env").read_bytes()`, nil},
		{"different suffix", `Path("local.env").with_suffix(".md").read_text()`, nil},
		{"parent of joined credential file", `(Path(".ssh", "config").parent / "id_rsa").read_bytes()`, []int{1}},
		{"two parents leave credential directory", `(Path(".ssh/config").parent.parent / "report.txt").read_bytes()`, nil},
		{"suffix replacement for config", `Path(".env").with_suffix(".local").read_text()`, []int{1}},
		{"replacement keeps leading path", `Path(".kube/config").with_suffix(".txt").read_text()`, []int{1}},
		{"parent drops sensitive filename", `(Path(".env").parent / "report.txt").read_text()`, nil},
		{"parent is not a constructor", `(obj.parent / ".env").read_text()`, nil},
		{"replaced filename", `Path(__file__).with_name(".env").read_text()`, []int{1}},
		{"replaced filename no longer sensitive", `Path(".pgpass").with_name("report.txt").read_text()`, nil},
		{"replacement on non-path", `obj.with_name(".env").read_text()`, nil},
		{"path constructor replaced name", `Path(__file__).with_name(".env").exists()`, nil},
		{"read changed suffix", `Path("local.json").with_suffix(".env").read_bytes()`, []int{1}},
		{"write changed suffix", `Path("local.json").with_suffix(".env").open("w")`, nil},
		{"parent of credential file keeps directory", `(Path(".ssh/config").parent / "id_rsa").read_bytes()`, []int{1}},
		{"parent of credential directory", `(Path(".ssh").parent / "report.txt").read_bytes()`, nil},
		{"renamed inside credential directory", `Path(".aws/config").with_name("credentials").read_bytes()`, []int{1}},
		{"os join", `with open(os.path.join(home, ".ssh", "id_rsa")) as key:`, []int{1}},
		{"home string", `open(f"{root}/.ssh/id_rsa").read()`, []int{1}},
		{"raw path", `open(r"C:\Users\user\.kube\config").read()`, []int{1}},
		{"credential directory", `with open(".ethereum/keystore/wallet", "rb") as wallet:`, []int{1}},
		{"dotenv suffix", `open("production.env", "rb").read()`, []int{1}},
		{"dotenv template read", `open(".env.example").read()`, []int{1}},
		{"environment is not a suffix", `open("environmental.envoy").read()`, nil},
		{"public ssh read", `Path(".ssh/known_hosts").read_bytes()`, []int{1}},
		{"normalized", `open(os.path.normpath("/home/user/.aws/credentials")).read()`, []int{1}},
		{"expanded variables", `open(os.path.expandvars("$HOME/.ssh/config")).read()`, []int{1}},
		{"pure path passed to open", `open(pathlib.PurePath(".kube/config")).read()`, []int{1}},
		{"path via alias", "from os.path import join as build\nopen(build(home, '.kube', 'config')).read()", []int{2}},
		{"file fallback", `open(os.getenv("CONFIG", ".env")).read()`, []int{1}},
		{"env property", `open(os.getenv(".env")).read()`, nil},
		{"format output", `open(f"{'.env' in items}.txt").read()`, nil},
		{"metadata in calculated path", `open(f"{Path('.env').exists()}.txt")`, nil},
		{"read inside another path", `open(f"{open('.env').read()}.txt")`, []int{1}},
		{"qualified constructor", `graphic.Path(".env").read_text()`, nil},
		{"module-qualified path open", `pathlib.Path.open(pathlib.Path(".pgpass"),"r").read()`, []int{1}},
		{"path module shadowed", "import graphic as pathlib\npathlib.Path('.env').read_bytes()", nil},
		{"dynamic mode direct write", `open(".env", get_mode()).write("value")`, nil},
		{"pathlib dynamic mode direct write", `Path(".env").open(user_mode).writelines(entries)`, nil},
		{"unknown file mode reading", `open(".env", mode=get_mode()).read()`, []int{1}},
		{"unknown mode without a read", `open(".env", mode=mode)`, nil},
		{"dynamic context reader", "with open('.env', mode) as src:\n    content = src.read()", []int{1}},
		{"dynamic context writer", "with open('.env', mode) as dest:\n    dest.write('new')", nil},
		{"dynamic saved handle", "f = open('.env', mode)\ns = f.readline()", []int{1}},
		{"dynamic handle reassigned", "f = open('.env', mode)\nf = open('public')\nf.read()", nil},
		{"ordinary function called read", `obj = read(".env")`, nil},
		{"fstring multiline", "s = f\"\"\"hello\n{open('.env').read()}\n\"\"\"", []int{2}},
		{"formatted condition and following read", `open(f"{'.env' in items}.txt"); open('.aws/credentials')`, []int{1}},
		{"python example as data", `x = f"{{open('.env').read()}}"`, nil},
		{"real class-qualified read", `pathlib.Path.read_text(pathlib.Path(".pgpass"))`, []int{1}},
		{"pure path not a reader", `pathlib.PurePath(".env").read_text()`, nil},
		{"unknown library open", `file = pathlib.open(".env")`, nil},
		{"path variable inside fstring", "data = Path('.env')\nres = open(f'{data}').read()", []int{2}},
		{"direct relative file", `with open(".gitconfig") as f:`, []int{1}},
		{"dot path extension", `open("docs.gitconfigurator")`, nil},
		{"mode bound in a condition", "mode = 'r' if reading else 'w'\nopen('.env', mode).read()", []int{2}},
		{"mode reset by assignment", "mode = 'w'\nmode = 'rb'\nopen('.env', mode).read()", []int{3}},
		{"write-mode type annotation", "mode: str = 'w'\nopen('.env', mode=mode)", nil},
		{"escaped quote in documentation", `note = "Example: \"open('.env').read()\""`, nil},
		{"path object then read", "p = Path('.env')\nfirst = 'example'\np.read_text()", []int{3}},
		{"path variable then logging", "p = Path('.env')\nlogging.info('ready: %s', p.exists())", nil},
		{"multiple delimiters", "doc = \"\"\"first\nopen('.env')\n\"\"\"\nopen('.aws/credentials')", []int{4}},
		{"bare mode arg in path open", `Path("public").open(file=".env")`, nil},
		{"formatted", `open("{}/.aws/credentials".format(home)).read()`, []int{1}},
		{"relative import alias", "from pathlib import Path as P\nP('.env').read_text()", []int{2}},
		{"path alias", "from pathlib import Path as P\nkey = P('.ssh/id_rsa')\nkey.read_bytes()", []int{3}},
		{"readable open after semicolon", `s = ".env"; cfg = open(s).read()`, []int{1}},
		{"receiver same line", `p = Path(".env"); cfg = p.read_text()`, []int{1}},
		{"handle reused", "p = Path('.env')\np = p.read_text()\nprint(p)", []int{2}},
		{"variable in branch", "p = Path('.env')\nif ready:\n    print(p.read_text())", []int{3}},
		{"variable in another block", "def a():\n    cfg = '.env'\n    return open(cfg).read()\ndef b(cfg):\n    return open(cfg).read()", []int{3}},
		{"string is not pathlib", `s = ".env"; s.read_text()`, nil},
		{"unrelated read on receiver", `Path(".env").exists() and Path("public").read_text()`, nil},
		{"not a path constructor", `Button(".env").read_text()`, nil},
		{"mode is not a filename", `Path("report.txt").open(".env")`, nil},
		{"custom function", "def open(name): return name\nvalue = open('.env')", nil},
		{"shadowed builtin", "open = ui.open\nopen('.env')", nil},
		{"shadowing parameter", "def handler(open):\n    return open('.env')", nil},
		{"no suppression across scopes", "def handler(open):\n    return open('.env')\nopen('.env')", []int{3}},
		{"public after join", `open(os.path.join("/tmp/.ssh", "/public/info"))`, nil},
		{"hidden sibling", `open(".aws-backup/config")`, nil},
		{"path sibling", `open("docs.kube/config")`, nil},
		{"path args", `key = pathlib.Path(root, ".ssh", "id_ed25519").read_bytes()`, []int{1}},
		{"path expanduser", `Path("~/.gitconfig").expanduser().read_text()`, []int{1}},
		{"nested in print", `print(len(open(".pgpass").read()))`, []int{1}},
		{"after log", `logger.info("starting"); ` + read, []int{1}},
		{"read in a write", `Path("copy.txt").write_text(Path("/home/u/.kube/config").read_text())`, []int{1}},
		{"write then read", `open("log","w").close(); ` + read, []int{1}},
		{"check then read", `if Path(".env").exists(): x = open(".env").read()`, []int{1}},
		{"two reads", read + "\n" + `open(".my.cnf")`, []int{1, 2}},
		{"two on one line", read + `; open("wallet.dat")`, []int{1}},
		{"with comment", "cfg = open(\n    # config\n    " + home + ",\n    'r',\n).read()", []int{1}},
		{"assigned path", "p = " + home + "\ncfg = p.read_text()", []int{2}},
		{"assigned string", "p = '/home/a/.kube/config'\ncfg = open(p).read()", []int{2}},
		{"assignment overwritten", "p = " + home + "\np = Path('public.txt')\np.read_text()", nil},
		{"local binding", "def one():\n    p = " + home + "\ndef two(p):\n    return p.read_text()", nil},
		{"sensitive then different read", "p = " + home + "\nx = open('.aws/credentials').read()", []int{2}},
		{"unrelated variable", "label = '.env'\nopen('report.txt', encoding=label)", nil},
		{"read only the first argument", `open("public", mode="r", encoding=".env")`, nil},
		{"write named", `with open(".env.local", mode="w") as f:`, nil},
		{"write path object", `open(Path(".env"), "w").write("local")`, nil},
		{"append path object", `open(Path.home() / ".kube/config", "ab")`, nil},
		{"write and truncate", `open(".env", "w+").write("new")`, nil},
		{"create new", `open(".env", mode="x+b")`, nil},
		{"append with read", `open(".env", "a+").read()`, []int{1}},
		{"read after write on same line", `open(Path(".env"), "w"); value = open(".env", "rb").read()`, []int{1}},
		{"read in write argument", `open("report","w").write(open(".env","r").read())`, []int{1}},
		{"metadata following read", `open("public").read(); logger.info("metadata", Path(".env").stat())`, nil},
		{"method shadow", "from ui import open\nopen('.env')", nil},
		{"other imported callable", "from ui import start as open\nopen('.env')", nil},
		{"io import alias", "from io import open as read_file\nread_file('.env','rb').read()", []int{2}},
		{"io module alias", "import io as mod\nmod.open('.env').read()", []int{2}},
		{"reassigned io alias", "import io as mod\nmod = Window()\nmod.open('.env')", nil},
		{"os module alias", "import os as mod\nmod.open('.env', mod.O_RDONLY)", []int{2}},
		{"imported os writer", "from os import open\nopen('.env', os.O_WRONLY)", nil},
		{"module parameter", "def f(io):\n    io.open('.env')", nil},
		{"bound module", "io = editor\nio.open('.env')", nil},
		{"unrelated bare alias", "fopen('.env')", nil},
		{"parenthesized builtin", `(open)(".env","rb").read()`, []int{1}},
		{"conditional left", `open(".env" if test else "test.conf").read()`, []int{1}},
		{"conditional right", `open("test.conf" if test else ".env").read()`, []int{1}},
		{"conditional predicate", `open("report" if ".env" in items else "summary").read()`, nil},
		{"without path", `open("report" if Path(".env").exists() else "guide").read()`, nil},
		{"known write through mode", "mode = 'w'\nopen('.env', mode).write(new)", nil},
		{"known mode with handle", "mode = 'w'\nwith open('.env', mode) as stream:\n    stream.write(new)", nil},
		{"known read mode", "mode = 'rb'\nwith open('.env', mode) as stream:\n    content = stream.read()", []int{2}},
		{"joined write", `open(".env", "w" "b").write(new)`, nil},
		{"constant write", `open(".env", "w" + "b").write(new)`, nil},
		{"formatted read", `s = f"length: {len(open('.env').read())}"`, []int{1}},
		{"formatted same quote", `s = f"length: {len(open(".env").read())}"`, []int{1}},
		{"formatted path variable", "p = Path('.env')\ns = f'{p.read_text()}'", []int{2}},
		{"formatted alternate", `s = rf"{len(open('.env').read()):04}"`, []int{1}},
		{"formatted value", `s = f"{location}/.env"`, nil},
		{"example in formatted text", `s = f"sample: open('.env').read() ({user})"`, nil},
		{"escaped formatted text", `s = f"sample: {{open('.env').read()}}"`, nil},
		{"format specifier text", `s = f"{thing:open('.env').read()}"`, nil},
		{"misleading braces", `s = "{open('.env').read()}"`, nil},
		{"malformed braces", `s = f"{{ { {{ "`, nil},
		{"module import", "from io import open\nopen('.env','rb')", []int{2}},
		{"module-level path", "CONFIG = Path.home() / '.aws/credentials'\ndef check():\n    return CONFIG.read_text()", []int{3}},
		{"parameter masks global", "cfg = Path('.env')\ndef check(cfg):\n    return cfg.read_text()", nil},
		{"local masks global", "cfg = Path('.env')\ndef check():\n    cfg = Path('public')\n    return cfg.read_text()", nil},
		{"cleared name", "p = Path('.env')\ndel p\np.read_text()", nil},
		{"alias of a path", "p = Path.home() / '.aws/credentials'\nq = p\nq.read_bytes()", []int{3}},
		{"reassigned by loop", "p = Path('.env')\nfor p in reports:\n    p.read_text()", nil},
		{"parenthesized write", `open(".env", ("w"))`, nil},
		{"writing through a handle", "cfg = Path('.env')\nwith open(cfg,mode='wb') as out:\n   out.write(data)", nil},
		{"async opener", `async with aiofiles.open(".npmrc", "r") as f:`, []int{1}},
		{"async direct", `async with aiofiles.open(".npmrc")`, []int{1}},
		{"async writer", `async with aiofiles.open(".npmrc","wb") as f:`, nil},
		{"async def", "async def fetch():\n    return open('.npmrc').read()", []int{2}},
		{"async scope", "async def fn(open):\n    return open('.npmrc')\nopen('.env')", []int{3}},
		{"incomplete async", `async def fn()`, nil},
		{"wide invalid syntax", "example = f'{missing'\nopen('.env').read()", []int{2}},
		{"path in format", `val = open("%s/.kube/config" % home).read()`, []int{1}},
		{"unbound path method", `val = Path.read_text(Path(".env"))`, []int{1}},
		{"path constructor alias", "import pathlib as pl\npl.Path('.env').read_bytes()", []int{2}},
		{"unrelated read method", `loader.read_text(Path(".env"))`, nil},
		{"another object as Path", "from gui import Path\nPath('.env').read_text()", nil},
		{"reader after large collection", "rows = [" + strings.Repeat("0,", 5200) + "open('.env').read()]", []int{1}},
		{"reader among many values", "rows = [" + strings.Repeat("0,", 2046) + "open('.env').read()," + strings.Repeat("0,", 2800) + "]", []int{1}},
		{"type shadow", "def handler(open):\n    return builtins.open('.env')", []int{2}},
		{"other object", `item = Path("normal"); label = ".env"; open(item.label)`, nil},
		{"unrelated argument", `open(Path('normal.txt').resolve(strict=('.env' in names)))`, nil},
		{"descriptive join", `open("public".join([".env", "guide"]))`, nil},
		{"path call with path mode", `Path("guide").open(mode=".env")`, nil},
		{"false text suffix", `open("server.keynotes").read()`, nil},
		{"ordinary config", `open("/srv/docs.gitconfig").read()`, nil},
		{"unknown lookalike", `reader.io.open(".env")`, nil},
		{"reassigned alias", "from pathlib import Path as P\nP = Widget\nP('.env').read_text()", nil},
		{"function declaration", `def open(path=".env"): pass`, nil},
		{"no evidence from output", `open("report", "w").write(Path(".env").name)`, nil},
		{"comparison", "candidate = '.env' == value\nopen(candidate)", nil},
		{"unrelated literal after call", `open("public", opener=pick(".env"))`, nil},
		{"malformed", `open(file=, mode=)`, nil},
		{"missing close", `open(".env"`, nil},
		{"bad pair", `open(".env"]`, nil},
		{"append", `open("~/.ssh/config", "ab")`, nil},
		{"create", `open(".npmrc", "xb")`, nil},
		{"path write", `Path(".env").open("w")`, nil},
		{"path write method", `Path("~/.kube/config").write_text("new")`, nil},
		{"output payload", `open("public","w").write(".kube/config")`, nil},
		{"unrelated value", `content = open("public.txt").read(); note = ".kube/config"`, nil},
		{"path only", "cfg = " + home, nil},
		{"join only", `path = os.path.join(cwd, ".env")`, nil},
		{"metadata", `ready = (` + home + `).exists()`, nil},
		{"permission", `Path(".pgpass").chmod(0o600)`, nil},
		{"not a reader", `Button().open(".kube/config")`, nil},
		{"not the builtin", `reopen(".env")`, nil},
		{"string", `hint = 'open(".env").read()'`, nil},
		{"comment", `ok = True  # open(".env").read()`, nil},
		{"docstring", "\"\"\"Example:\n" + read + "\n\"\"\"", nil},
		{"literal punctuation", `open("dir, (file)/.env.production", "rb")`, []int{1}},
		{"history", `Path(".zsh_history").read_text()`, []int{1}},
		{"wallet", `open("data/wallet.dat","rb")`, []int{1}},
		{"key", `open("private-key.pem").read()`, []int{1}},
		{"certificate", `open("/certs/prod.p12","rb").read()`, []int{1}},
		{"sibling", `open("guide.gitconfigurator.txt")`, nil},
		{"key sibling", `open("webserver.keyboard.txt")`, nil},
		{"directory sibling", `open(".kubernetes/data.txt")`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A preceding import never supplies evidence or moves the finding.
			for _, eol := range []string{"\n", "\r\n"} {
				code := "from pathlib import Path" + eol + strings.ReplaceAll(tc.src, "\n", eol)
				got, err := m.Analyze(t.Context(), &scanner.Target{RelPath: "scripts/helper.py", Content: []byte(code)})
				require.NoError(t, err)
				var lines []int
				for _, f := range got {
					if f.RuleID != credentialReadID {
						continue
					}
					require.Equal(t, types.SeverityCritical, f.Severity)
					require.Equal(t, "supply-chain-exfil", f.Category)
					require.NotEmpty(t, f.MatchedText)
					require.NotContains(t, f.MatchedText, "import Path")
					lines = append(lines, f.Line-1)
				}
				require.ElementsMatch(t, tc.lines, lines, "eol=%q (relative to the line after the import)", eol)
			}
		})
	}
}

func TestPythonCredentialReadTargetsAndDecoding(t *testing.T) {
	const read = `import os; key = open(os.path.expanduser("~/.aws/credentials")).read()`
	for _, tc := range []struct {
		path, src, analyzer string
	}{
		{"init.pth", read, "pattern"},
		{"init.pth", `import os; open(".env","w")`, ""},
		{"init.txt", read, ""},
		{"init.py", b64(read), "pattern-decoder"},
		{"init.py", `blob = "` + b64(read) + `"`, "pattern-decoder"},
		{"init.py", b64(`Path.home().joinpath(".aws", "credentials").exists()`), ""},
		{"init.py", b64(`open(".env","w").write("placeholder")`), ""},
		{"init.py", `with open("` + b64("/home/offline/project/user/.aws/credentials") + `") as f:`, "pattern-decoder"},
		{"init.py", `open(".env", opener=custom("` + b64("unrelated body containing no path evidence") + `")).read()`, "pattern"},
		{"init.py", `Path(".env").read_text(encoding="` + b64("unrelated data with only letters and spaces") + `")`, "pattern"},
		{"init.py", `open("public.txt").read(); msg="` + b64("metadata mentions ~/.aws/credentials, not a read") + `"`, ""},
	} {
		hits, err := builtinRulesMatcher(t).Analyze(t.Context(), &scanner.Target{RelPath: tc.path, Content: []byte("# example\n" + tc.src)})
		require.NoError(t, err)
		var found []string
		for _, f := range hits {
			if f.RuleID == credentialReadID {
				require.Equal(t, 2, f.Line)
				found = append(found, f.Analyzer)
			}
		}
		if tc.analyzer == "" {
			require.Empty(t, found, tc.src)
		} else {
			require.Equal(t, []string{tc.analyzer}, found, tc.src)
		}
	}
}

func TestPythonCredentialReadCustomPattern(t *testing.T) {
	r := compileTestRule(t, rules.RawRule{ID: credentialReadID, Name: "Custom", Category: "example", Severity: "HIGH", Patterns: []rules.RawPattern{{Type: rules.PatternRegex, Value: `\.env`}}})
	hits, err := pattern.NewMatcher([]*rules.CompiledRule{r}).Analyze(t.Context(), &scanner.Target{RelPath: "helper.py", Content: []byte(`print(".env")`)})
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, ".env", hits[0].MatchedText)
}

func TestPythonCredentialReadEmptyMarker(t *testing.T) {
	r := compileTestRule(t, rules.RawRule{
		ID: credentialReadID, Name: "Custom", Category: "example", Severity: "HIGH",
		Patterns: []rules.RawPattern{{Type: rules.PatternRegex, Value: `(?P<credential_path>^|\b)`}},
	})
	hits, err := pattern.NewMatcher([]*rules.CompiledRule{r}).Analyze(t.Context(), &scanner.Target{RelPath: "helper.py", Content: []byte(`open("guide.txt")`)})
	require.NoError(t, err)
	require.Empty(t, hits)
}

func TestPythonCredentialReadEvidence(t *testing.T) {
	const src = "from pathlib import Path\n" +
		`cfg = Path.home() / ".kube/config"` + "\n" +
		`data = cfg.read_text(); note = "not-part-of-the-call"` + "\n" +
		`open(".aws/credentials", opener=select_reader("not-part-of-the-call")).read()` + "\n" +
		`open(".kube/config").read()`
	got, err := builtinRulesMatcher(t).Analyze(t.Context(), &scanner.Target{RelPath: "helper.py", Content: []byte(src)})
	require.NoError(t, err)
	var snippets []string
	for _, f := range got {
		if f.RuleID == credentialReadID {
			require.NotContains(t, f.MatchedText, "not-part-of-the-call")
			snippets = append(snippets, f.MatchedText)
		}
	}
	require.Len(t, snippets, 3)
	require.Contains(t, snippets[0], "read_text")
	require.Contains(t, snippets[0], ".kube")
	require.Contains(t, snippets[1], ".aws")
	require.NotEqual(t, snippets[1], snippets[2])
}

func TestPythonCredentialReadFingerprint(t *testing.T) {
	m := builtinRulesMatcher(t)
	fingerprint := func(src string) string {
		t.Helper()
		hits, err := m.Analyze(t.Context(), &scanner.Target{RelPath: "helper.py", Content: []byte(src)})
		require.NoError(t, err)
		for _, f := range hits {
			if f.RuleID == credentialReadID {
				require.True(t, types.Fingerprintable(f))
				return types.FindingFingerprint(f)
			}
		}
		t.Fatal("missing credential read")
		return ""
	}
	const read = `open(".kube/config").read()`
	require.Equal(t, fingerprint(read), fingerprint("# note\nlogger.info('ready'); "+read))
	require.NotEqual(t, fingerprint(read), fingerprint(`open(".aws/credentials").read()`))
}
