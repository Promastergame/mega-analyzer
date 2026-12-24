import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const project=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
test('clean checkout startup explains the missing build before opening a listener',()=>{
  const directory=fs.mkdtempSync(path.join(os.tmpdir(),'site-check-dev-'));
  try{
    const result=spawnSync(process.execPath,[path.join(project,'web/site-check/dev-server.mjs')],{env:{...process.env,SITE_CHECK_RELEASE_DIR:directory},encoding:'utf8',timeout:10000});
    assert.equal(result.status,1);assert.match(result.stderr,/scripts\/build_web_site\.py/);assert.match(result.stderr,/SITE_CHECK_RELEASE_DIR/);
    assert.doesNotMatch(result.stderr,/ENOENT|at .*\.mjs/);assert.equal(result.stdout,'');
    fs.writeFileSync(path.join(directory,'build-info.json'),'{broken');
    const invalid=spawnSync(process.execPath,[path.join(project,'web/site-check/dev-server.mjs')],{env:{...process.env,SITE_CHECK_RELEASE_DIR:directory},encoding:'utf8',timeout:10000});
    assert.equal(invalid.status,1);assert.match(invalid.stderr,/Invalid website build-info/);assert.doesNotMatch(invalid.stderr,/at .*\.mjs/);
  }finally{fs.rmSync(directory,{recursive:true,force:true});}
});
