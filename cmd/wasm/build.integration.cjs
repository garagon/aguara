const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {createHash} = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {test} = require('node:test');

test('the pinned WASM package runs with its own runtime and reports the checkout commit', async t => {
    const root = path.resolve(__dirname, '../..');
    const builder = path.join(__dirname, 'build.cjs');
    const pin = execFileSync(process.execPath, [builder, '--toolchain'], {encoding: 'utf8'}).trim();
    assert.match(pin, /^go1\.\d+\.\d+$/);

    // Only this preparation step may download the compiler and its target dependencies.
    execFileSync('go', ['list', '-mod=readonly', '-deps', './cmd/wasm'], {
        cwd: root, stdio: ['ignore', 'ignore', 'inherit'],
        env: {...process.env, GOTOOLCHAIN: pin, GOWORK: 'off', GOENV: 'off', GOFLAGS: '',
            GOOS: 'js', GOARCH: 'wasm', CGO_ENABLED: '0'},
    });

    const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'aguara-check-'));
    t.after(() => fs.rmSync(temp, {recursive: true, force: true}));
    const dir = path.join(temp, 'bundle');
    execFileSync(process.execPath, [builder, dir], {cwd: root, stdio: 'inherit'});
    const read = name => fs.readFileSync(path.join(dir, name));
    const files = ['LICENSE-Aguara', 'LICENSE-Go', 'aguara.wasm', 'build.json', 'wasm_exec.js'];
    const sums = files.map(name => createHash('sha256').update(read(name)).digest('hex') + '  ' + name);
    assert.equal(read('SHA256SUMS').toString(), sums.join('\n') + '\n');

    const commit = execFileSync('git', ['rev-parse', 'HEAD'], {cwd: root, encoding: 'utf8'}).trim();
    const info = JSON.parse(read('build.json'));
    assert.equal(info.commit, commit);
    assert.equal(info.version, 'dev');
    assert.equal(info.toolchain, pin);
    require(path.join(dir, 'wasm_exec.js'));
    const go = new Go();
    const {instance} = await WebAssembly.instantiate(read('aguara.wasm'), go.importObject);
    // The scanner registers its callbacks at startup and stays alive for later scans.
    void go.run(instance);
    const {tool} = JSON.parse(aguaraEngineManifest());
    assert.equal(tool.commit, commit);
    assert.equal(tool.version, info.version);
});
