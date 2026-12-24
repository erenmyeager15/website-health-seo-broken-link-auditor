'use strict';

// The last released Crawlee 3 parser still expects DomUtils.isTag. DomUtils 4
// moved this public type guard to DomHandler; expose that single fixed-package
// export without restoring any removed traversal implementation. Refuse any
// unreviewed version, unexpected resolution path, or modified source.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { createRequire } = require('node:module');
const root = fs.realpathSync(path.join(__dirname, '..'));
const nodeModules = fs.realpathSync(path.join(root, 'node_modules'));
assert.equal(nodeModules, path.join(root, 'node_modules'), 'Refusing a redirected node_modules directory');
const checkOnly = process.argv.includes('--check');
const digest = data => crypto.createHash('sha256').update(data).digest('hex');
const originalHash = '8833c2c735d646f1e60989bad8a9fb7fcfc482bafd0333a44b19763b112bc8fa';
const updatedHash = 'bcce460eecfd79983d4905ed69c71ba39885f250598d566a5962bb5ebc381726';
const handlerHash = 'f76455c2b1263761d98766c84ffdbA453bdd9971488dc18be9cb0a029fa5d911'.toLowerCase();
const addition = Buffer.from("\nexport { isTag } from 'domhandler';\n", 'utf8');

function installed(entry, expectedName, expectedVersion) {
    const target = fs.realpathSync(entry);
    const rel = path.relative(nodeModules, target);
    assert.ok(rel && !path.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + path.sep),
        'Dependency must resolve inside this project node_modules');
    let dir = path.dirname(target);
    while (dir !== nodeModules && dir.startsWith(nodeModules + path.sep)) {
        const manifest = path.join(dir, 'package.json');
        if (fs.existsSync(manifest)) {
            const pkg = JSON.parse(fs.readFileSync(manifest, 'utf8'));
            if (pkg.name === expectedName) {
                assert.equal(pkg.version, expectedVersion, 'Unreviewed version of ' + expectedName);
                return target;
            }
        }
        dir = path.dirname(dir);
    }
    throw new Error('Unexpected manifest for ' + expectedName);
}

const app = createRequire(path.join(root, 'package.json'));
const sdk = createRequire(installed(app.resolve('apify'), 'apify', '3.7.2'));
const utils = createRequire(installed(sdk.resolve('@crawlee/utils'), '@crawlee/utils', '3.18.2'));
const core = createRequire(installed(sdk.resolve('@crawlee/core'), '@crawlee/core', '3.18.2'));
const cheerio = createRequire(installed(utils.resolve('cheerio'), 'cheerio', '1.0.0-rc.12'));
const selector = createRequire(installed(cheerio.resolve('cheerio-select'), 'cheerio-select', '2.1.0'));
const css = createRequire(installed(selector.resolve('css-select'), 'css-select', '5.2.2'));
const dom = installed(selector.resolve('domutils'), 'domutils', '4.1.2');
assert.equal(dom, installed(css.resolve('domutils'), 'domutils', '4.1.2'));
assert.equal(dom, installed(cheerio.resolve('domutils'), 'domutils', '4.1.2'));
assert.equal(dom, fs.realpathSync(path.join(nodeModules, 'domutils', 'dist', 'index.js')));
installed(css.resolve('css-what'), 'css-what', '8.1.0');
installed(cheerio.resolve('parse5'), 'parse5', '8.1.1');
installed(core.resolve('minimatch'), 'minimatch', '11.0.22');
const domRequire = createRequire(dom);
const handler = installed(domRequire.resolve('domhandler'), 'domhandler', '6.0.1');
const handlerImplementation = path.join(path.dirname(handler), 'node.js');
assert.equal(digest(fs.readFileSync(handlerImplementation)), handlerHash, 'Unexpected upstream isTag implementation');

const bytes = fs.readFileSync(dom);
const currentHash = digest(bytes);
if (currentHash === originalHash && !checkOnly) {
    const patched = Buffer.concat([bytes, addition]);
    assert.equal(digest(patched), updatedHash, 'Unexpected compatibility bridge content');
    fs.writeFileSync(dom, patched);
} else {
    assert.equal(currentHash, updatedHash, 'DOM compatibility bridge missing or unreviewed bytes');
}
assert.equal(digest(fs.readFileSync(dom)), updatedHash);
const exported = selector('domutils').isTag;
const upstream = domRequire('domhandler').isTag;
assert.equal(exported, upstream);
for (const type of ['tag', 'script', 'style', 'text', 'comment', 'root']) {
    assert.equal(exported({ type }), ['tag', 'script', 'style'].includes(type), 'Unexpected isTag semantics');
}
console.log('Verified fixed SDK parser dependency versions and one-export compatibility bridge.');
