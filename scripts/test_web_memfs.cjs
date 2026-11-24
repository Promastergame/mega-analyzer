const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const scope={Uint8Array,Date,Map};vm.createContext(scope);vm.runInContext(fs.readFileSync('web/wasm/memfs.js','utf8'),scope);
const mem=new scope.MegaMemoryFS(()=>{},1024*1024);
function invoke(fs,name,...args){let result,error;fs[name](...args,(e,v)=>{error=e;result=v;});if(error)throw error;return result;}
const call=(name,...args)=>invoke(mem,name,...args);
const fd=call('open','/workspace/report.txt',66,448),chunk=new Uint8Array(1024).fill(90);let buffers=new Set();
for(let i=0;i<512;i++){call('write',fd,chunk,0,chunk.length,null);buffers.add(mem.get('/workspace/report.txt').storage.buffer);}
assert.ok(buffers.size<20,'append must grow geometrically');assert.equal(mem.used,512*1024);assert.ok(mem.allocated<=mem.limit);
call('ftruncate',fd,1024);call('ftruncate',fd,2048);assert.ok(mem.get('/workspace/report.txt').data.subarray(1024).every(b=>b===0),'regrowth must zero truncated bytes');
const hole=new Uint8Array([1,2]);call('write',fd,hole,0,2,4096);assert.ok(mem.get('/workspace/report.txt').data.subarray(2048,4096).every(b=>b===0));
mem.put('/workspace/other',new Uint8Array(mem.limit-4098));assert.equal(mem.used,mem.limit);assert.ok(mem.allocated<=mem.limit,'spare buffers must compact under quota pressure');
assert.throws(()=>call('write',fd,hole,0,2,4098),{code:'ENOSPC'});assert.equal(mem.used,mem.limit);
call('unlink','/workspace/other');call('rename','/workspace/report.txt','/workspace/report.txt');assert.equal(mem.used,4098);
const snapshot=mem.snapshot('/workspace');assert.equal(snapshot[0].bytes.buffer.byteLength,4098,'transfer only logical file bytes');
call('ftruncate',fd,0);assert.equal(mem.used,0);assert.equal(mem.allocated,0);call('close',fd);
const input=new Uint8Array([1,2,3]);
mem.put('/inputs/copied',input);
mem.putOwnedBuffer('/inputs/owned',input.buffer);
assert.notEqual(mem.get('/inputs/copied').data.buffer,input.buffer);
assert.equal(mem.get('/inputs/owned').data.buffer,input.buffer);
assert.equal(mem.used,6);assert.equal(mem.allocated,6);
assert.throws(()=>mem.putOwnedBuffer('/inputs/owned',new ArrayBuffer(mem.limit)),{code:'ENOSPC'});
assert.equal(mem.get('/inputs/owned').data.buffer,input.buffer);
// Names and descriptors independently own an inode. Unlink must not let a
// caller accumulate arbitrary buffers outside the quota through open handles.
const unlinked=new scope.MegaMemoryFS(()=>{},64);
unlinked.put('/tmp/x',new Uint8Array(64).fill(7));
const a=invoke(unlinked,'open','/tmp/x',2,448),b=invoke(unlinked,'open','/tmp/x',0,448);
invoke(unlinked,'unlink','/tmp/x');
assert.equal(unlinked.used,64);assert.equal(unlinked.allocated,64);
assert.equal(invoke(unlinked,'fstat',a).nlink,0);
assert.throws(()=>unlinked.put('/tmp/y',new Uint8Array(1)),{code:'ENOSPC'});
invoke(unlinked,'close',a);assert.equal(unlinked.used,64);
const read=new Uint8Array(64);assert.equal(invoke(unlinked,'read',b,read,0,64,0),64);assert.ok(read.every(v=>v===7));
invoke(unlinked,'close',b);assert.equal(unlinked.used,0);assert.equal(unlinked.allocated,0);assert.equal(unlinked.orphans.size,0);
for(let i=0;i<6;i++){unlinked.put('/tmp/x',new Uint8Array(64));const fd=invoke(unlinked,'open','/tmp/x',0,448);invoke(unlinked,'unlink','/tmp/x');assert.throws(()=>unlinked.put('/tmp/y',new Uint8Array(64)),{code:'ENOSPC'});invoke(unlinked,'close',fd);}

for(const operation of ['put','rename']){
 const fs=new scope.MegaMemoryFS(()=>{},128);
 fs.put('/tmp/old',new Uint8Array(64).fill(3));
 const fd=invoke(fs,'open','/tmp/old',2,448);
 if(operation==='put')fs.put('/tmp/old',new Uint8Array(64).fill(9));
 else{fs.put('/tmp/new',new Uint8Array(64).fill(9));invoke(fs,'rename','/tmp/new','/tmp/old');}
 assert.equal(fs.used,128);assert.equal(fs.allocated,128);
 assert.equal(fs.get('/tmp/old').data[0],9);
 const old=new Uint8Array(1);invoke(fs,'read',fd,old,0,1,0);assert.equal(old[0],3);
 assert.throws(()=>invoke(fs,'ftruncate',fd,65),{code:'ENOSPC'});
 invoke(fs,'ftruncate',fd,32);assert.equal(fs.used,96);
 invoke(fs,'ftruncate',fd,64);invoke(fs,'read',fd,read,0,64,0);assert.ok(read.subarray(32).every(v=>v===0));
 invoke(fs,'close',fd);assert.equal(fs.used,64);assert.equal(fs.allocated,64);
 invoke(fs,'unlink','/tmp/old');assert.equal(fs.used,0);assert.equal(fs.allocated,0);
}
const pressure=new scope.MegaMemoryFS(()=>{},8192);
const orphanFD=invoke(pressure,'open','/tmp/open',66,448);
invoke(pressure,'write',orphanFD,new Uint8Array([8]),0,1,null);
invoke(pressure,'unlink','/tmp/open');assert.equal(pressure.allocated,4096);
pressure.put('/tmp/full',new Uint8Array(8191));assert.equal(pressure.allocated,8192,'compact open unlinked files too');
invoke(pressure,'close',orphanFD);assert.equal(pressure.used,8191);assert.equal(pressure.allocated,8191);

const exporting=new scope.MegaMemoryFS(()=>{},16384);
const owned=new Uint8Array([1,2,3]);exporting.putOwnedBuffer('/workspace/exact',owned.buffer);
const growing=invoke(exporting,'open','/workspace/spare',66,448);invoke(exporting,'write',growing,owned,0,3,null);invoke(exporting,'close',growing);
const openFD=invoke(exporting,'open','/workspace/open',66,448);invoke(exporting,'write',openFD,owned,0,3,null);
const shared=new Uint8Array([4,5]);exporting.putOwnedBuffer('/workspace/shared',shared.buffer);exporting.putOwnedBuffer('/tmp/shared',shared.buffer);
const files=exporting.takeSnapshot('/workspace'),byName=new Map(files.map(f=>[f.path,f.bytes]));
assert.equal(byName.get('exact').buffer,owned.buffer,'exact owned buffer must transfer without a copy');
assert.equal(byName.get('spare').buffer.byteLength,3,'never transfer spare capacity');
assert.notEqual(byName.get('open').buffer,exporting.descriptor(openFD).node.data.buffer);
assert.notEqual(byName.get('shared').buffer,shared.buffer,'do not detach another file');
assert.equal(exporting.used,5);assert.ok(!exporting.nodes.has('/workspace/exact'));
const transferred=structuredClone(files,{transfer:files.map(f=>f.bytes.buffer)});
assert.equal(owned.buffer.byteLength,0);assert.equal(transferred.length,4);
invoke(exporting,'read',openFD,read,0,3,0);assert.equal(read[0],1);
invoke(exporting,'close',openFD);assert.equal(exporting.used,2);
console.log('PASS: append, holes/truncation, live-inode quota, replacement/rename, orphan compaction and owned terminal snapshots.');
