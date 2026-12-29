// Build the committed source, never a mixture of a tag and local edits.
// Requires Git, tar, Node and a locally available Go toolchain and modules.
const {execFileSync} = require('node:child_process');
const {createHash} = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const toolchain = 'go1.26.12';
const env = {
    ...process.env,
    GIT_NO_REPLACE_OBJECTS: '1', GIT_NO_LAZY_FETCH: '1',
    GOTOOLCHAIN: toolchain, GOENV: 'off', GOWORK: 'off',
    GOPROXY: 'off', GONOPROXY: 'none', GOFLAGS: '', GOEXPERIMENT: '', GOWASM: '',
    CGO_ENABLED: '0', GOOS: 'js', GOARCH: 'wasm',
};
// Invoking the builder from a hook or a different Go distribution must
// not redirect the source checkout or the runtime paired with the module.
for (const name of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GOROOT', 'TAR_OPTIONS']) {
    delete env[name];
}

function run(cwd, bin, ...args) {
    return execFileSync(bin, args, {cwd, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit']}).trim();
}

function build(args) {
    if (args.length === 1 && args[0] === '--toolchain') {
        console.log(toolchain);
        return;
    }
    if (args[0] === '--toolchain' || (args.length !== 1 && args.length !== 3)) {
        throw new Error('usage: node cmd/wasm/build.cjs --toolchain | OUTPUT [vMAJOR.MINOR.PATCH FULL_COMMIT]');
    }
    const output = path.resolve(args[0]);
    const version = args[1] ?? 'dev';
    if (args.length === 3) {
        if (!/^v[0-9]+\.[0-9]+\.[0-9]+$/.test(version)) throw new Error('expected a release tag');
        if (!/^[0-9a-f]{40}$/.test(args[2])) throw new Error('expected a full commit SHA');
    }
    const ref = version === 'dev' ? 'HEAD' : 'refs/tags/' + version;
    let commit;
    try {
        commit = run(root, 'git', 'rev-parse', '--verify', '--quiet', ref + '^{commit}');
    } catch (err) {
        if (err.status !== 1) throw err;
        throw new Error('missing local commit for ' + ref);
    }
    if (args.length === 3 && args[2] !== commit) throw new Error(version + ' is not the expected commit');
    if (fs.lstatSync(output, {throwIfNoEntry: false})) throw new Error('output already exists: ' + output);

    // Stage next to the destination so a failed build cannot publish half a pair.
    const temp = fs.mkdtempSync(path.join(path.dirname(output), '.aguara-wasm-'));
    try {
        const source = path.join(temp, 'source');
        const bundle = path.join(temp, 'bundle');
        fs.mkdirSync(source);
        fs.mkdirSync(bundle);
        const archive = path.join(temp, 'source.tar');
        run(root, 'git', 'archive', '--format=tar', '--output=' + archive, commit);
        run(source, 'tar', '-xf', archive);

        const go = (...args) => run(source, 'go', ...args);
        if (go('env', 'GOVERSION') !== toolchain) throw new Error('expected ' + toolchain);
        const goroot = go('env', 'GOROOT');
        const flags = '-s -w -X main.buildVersion=' + version + ' -X main.buildCommit=' + commit;
        go('build', '-p=1', '-mod=readonly', '-buildvcs=false', '-trimpath', '-ldflags', flags,
            '-o', path.join(bundle, 'aguara.wasm'), './cmd/wasm');
        fs.copyFileSync(path.join(goroot, 'lib/wasm/wasm_exec.js'), path.join(bundle, 'wasm_exec.js'));
        fs.copyFileSync(path.join(goroot, 'LICENSE'), path.join(bundle, 'LICENSE-Go'));
        fs.copyFileSync(path.join(source, 'LICENSE'), path.join(bundle, 'LICENSE-Aguara'));
        const info = {version, commit, toolchain, target: 'js/wasm', ldflags: flags};
        fs.writeFileSync(path.join(bundle, 'build.json'), JSON.stringify(info, null, 2) + '\n');
        const sums = fs.readdirSync(bundle).sort().map(name => {
            const bytes = fs.readFileSync(path.join(bundle, name));
            return createHash('sha256').update(bytes).digest('hex') + '  ' + name + '\n';
        });
        fs.writeFileSync(path.join(bundle, 'SHA256SUMS'), sums.join(''));
        fs.renameSync(bundle, output);
        console.log(version, commit, toolchain, output);
    } finally {
        fs.rmSync(temp, {recursive: true, force: true});
    }
}

try {
    build(process.argv.slice(2));
} catch (error) {
    console.error(error.message);
    process.exitCode = 1;
}
