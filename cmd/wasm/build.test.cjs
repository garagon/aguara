const assert = require('node:assert/strict');
const {spawnSync} = require('node:child_process');
const path = require('node:path');
const {test} = require('node:test');

// None of these requests should get as far as compiling or writing a bundle.
function refused(args, message) {
    const result = spawnSync(process.execPath, [path.join(__dirname, 'build.cjs'), ...args],
        {encoding: 'utf8', timeout: 5000});
    assert.ifError(result.error);
    assert.equal(result.status, 1);
    assert.match(result.stderr, message);
}

test('CI can read the exact toolchain before Go is available', () => {
    const result = spawnSync(process.execPath, [path.join(__dirname, 'build.cjs'), '--toolchain'],
        {encoding: 'utf8', env: {PATH: ''}, timeout: 5000});
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^go1\.\d+\.\d+\n$/);
    refused(['--toolchain', 'v1.2.3', '0'.repeat(40)], /usage:/);
});

test('an existing output is never replaced', () => {
    refused([__dirname], /output already exists/);
});

test('release builds require an exact tag and the independent full source commit', () => {
    const sha = '0'.repeat(40);
    refused(['out', 'v1.2.3'], /usage:/);
    refused(['out', 'main', sha], /expected a release tag/);
    refused(['out', 'v1.2.3', 'abc1234'], /full commit/);
    // A shallow checkout may not include release tags. Never use HEAD as fallback.
    refused(['out', 'v0.32.0', sha], /not the expected commit|missing local commit for refs\/tags\/v0\.32\.0/);
});
