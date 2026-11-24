// Execute the production ZIP worker, inspect every header and CRC, and prove
// that it reads bounded slices instead of materializing each complete file.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const source=fs.readFileSync('web/wasm/zip-worker.js','utf8');
let largestRead=0,wholeReads=0;
class InputBlob extends Blob {
 arrayBuffer(){wholeReads++;throw Error('whole-file read');}
 slice(start,end){largestRead=Math.max(largestRead,Math.min(end,this.size)-start);return super.slice(start,end);}
}
function run(files){return new Promise(resolve=>{
 const scope={Blob,Uint8Array,Uint32Array,TextEncoder,DataView,postMessage:resolve};scope.self=scope;
 vm.runInNewContext(source,scope);scope.onmessage({data:{files}});
});}
function crc32(bytes){let crc=0xffffffff;for(const byte of bytes){crc^=byte;for(let bit=0;bit<8;bit++)crc=crc&1?0xedb88320^(crc>>>1):crc>>>1;}return (crc^0xffffffff)>>>0;}
(async()=>{
 const files=[['nested/данные.txt',new InputBlob(['hello, ZIP!'])],['.mega-analyzer-decode-cache.json',new InputBlob(['{}'])],['large.bin',new InputBlob([new Uint8Array(2*1024*1024+31).fill(173)])],['empty',new InputBlob()]];
 const result=await run(files);assert.ok(!result.error,result.error);
 const bytes=Buffer.from(await result.blob.arrayBuffer());let offset=0;
 const locations=[];
 for(const [name,blob]of files){
  locations.push(offset);assert.equal(bytes.readUInt32LE(offset),0x04034b50);assert.equal(bytes.readUInt16LE(offset+6),0x800);
  const size=bytes.readUInt32LE(offset+18),length=bytes.readUInt16LE(offset+26);assert.equal(size,blob.size);
  assert.equal(bytes.subarray(offset+30,offset+30+length).toString(),name);
  const raw=bytes.subarray(offset+30+length,offset+30+length+size);
  assert.deepEqual(raw,Buffer.from(await Blob.prototype.arrayBuffer.call(blob)));assert.equal(bytes.readUInt32LE(offset+14),crc32(raw));offset+=30+length+size;
 }
 const centralStart=offset;
 for(let i=0;i<files.length;i++){
  assert.equal(bytes.readUInt32LE(offset),0x02014b50);assert.equal(bytes.readUInt32LE(offset+42),locations[i]);
  offset+=46+bytes.readUInt16LE(offset+28);
 }
 assert.equal(bytes.readUInt32LE(offset),0x06054b50);assert.equal(bytes.readUInt16LE(offset+10),files.length);assert.equal(bytes.readUInt32LE(offset+12),offset-centralStart);assert.equal(bytes.readUInt32LE(offset+16),centralStart);assert.equal(offset+22,bytes.length);
 assert.equal(wholeReads,0);assert.equal(largestRead,1024*1024);
 assert.equal((await (await run([])).blob.arrayBuffer()).byteLength,22);
 assert.match((await run(Array(65536).fill(files[0]))).error,/Too many/);
 assert.match((await run([['x'.repeat(65536),new Blob()]])).error,/ZIP limits/);
 class HugeBlob extends Blob {get size(){return 0x100000000;}}
 assert.match((await run([['large',new HugeBlob()]])).error,/ZIP limits/);
 console.log('PASS: ZIP CRC, UTF-8, hidden metadata, offsets, empty archive, classic limits and <=1 MiB reads.');
})().catch(error=>{console.error(error);process.exitCode=1;});
