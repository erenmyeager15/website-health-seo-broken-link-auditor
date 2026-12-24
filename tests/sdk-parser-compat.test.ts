import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {load} from 'cheerio';
test('Guarded SDK and direct actor parser both traverse actual synthetic DOM data',()=>{
 const guard=spawnSync(process.execPath,['scripts/verify-sdk-parser-compat.cjs','--check'],{encoding:'utf8'});
 assert.equal(guard.status,0,guard.stderr);
 const app=createRequire(import.meta.url);
 const sdk=createRequire(app.resolve('apify'));
 const utils=createRequire(sdk.resolve('@crawlee/utils'));
 const core=createRequire(sdk.resolve('@crawlee/core'));
 const legacy=utils('cheerio') as typeof import('cheerio');
 const fixture='<main><article class="sample"><h1>Coverage proof</h1><a href="/one">Link</a><table><tr><td>One</td></tr></table></article></main>';
 for(const parse of [load,legacy.load]){
  const $=parse(fixture);
  assert.equal($('main article.sample > h1').text(),'Coverage proof');
  assert.equal($('article a[href="/one"]').text(),'Link');
  assert.equal($('article table td').text(),'One');
 }
 const {minimatch}=core('minimatch') as typeof import('minimatch');
 assert.equal(minimatch('/site/one.html','/site/*.html'),true);
});
