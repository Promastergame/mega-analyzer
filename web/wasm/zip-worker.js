"use strict";

// Store-only ZIP: CRC runs off the UI thread, reads at most 1 MiB at a time,
// and the final archive references the original immutable Blobs.
const chunkSize=1024*1024,max32=0xffffffff;
const crcTable=Uint32Array.from({length:256},(_,n)=>{
  for(let k=0;k<8;k++)n=n&1?0xedb88320^(n>>>1):n>>>1;
  return n>>>0;
});
async function zip(files){
  if(!Array.isArray(files)||files.length>65535)throw Error("Too many files for a ZIP archive.");
  const chunks=[],central=[],enc=new TextEncoder();let offset=0,centralSize=0;
  for(const [path,blob]of files){
    const name=enc.encode(path);
    if(!name.length||name.length>65535||!(blob instanceof Blob)||blob.size>max32)throw Error("File exceeds classic ZIP limits.");
    if(offset+30+name.length+blob.size>max32)throw Error("Archive exceeds classic ZIP limits.");
    let crc=0xffffffff;
    for(let start=0;start<blob.size;start+=chunkSize){
      const bytes=new Uint8Array(await blob.slice(start,start+chunkSize).arrayBuffer());
      for(const byte of bytes)crc=crcTable[(crc^byte)&255]^(crc>>>8);
    }
    crc=(crc^0xffffffff)>>>0;
    const header=new Uint8Array(30+name.length),h=new DataView(header.buffer);
    h.setUint32(0,0x04034b50,true);h.setUint16(4,20,true);h.setUint16(6,0x800,true);h.setUint32(14,crc,true);h.setUint32(18,blob.size,true);h.setUint32(22,blob.size,true);h.setUint16(26,name.length,true);header.set(name,30);
    const record=new Uint8Array(46+name.length),r=new DataView(record.buffer);
    r.setUint32(0,0x02014b50,true);r.setUint16(4,20,true);r.setUint16(6,20,true);r.setUint16(8,0x800,true);r.setUint32(16,crc,true);r.setUint32(20,blob.size,true);r.setUint32(24,blob.size,true);r.setUint16(28,name.length,true);r.setUint32(42,offset,true);record.set(name,46);
    chunks.push(header,blob);central.push(record);offset+=header.length+blob.size;centralSize+=record.length;
  }
  if(offset+centralSize+22>max32)throw Error("Archive exceeds classic ZIP limits.");
  const end=new Uint8Array(22),e=new DataView(end.buffer);
  e.setUint32(0,0x06054b50,true);e.setUint16(8,central.length,true);e.setUint16(10,central.length,true);e.setUint32(12,centralSize,true);e.setUint32(16,offset,true);
  return new Blob([...chunks,...central,end],{type:"application/zip"});
}
self.onmessage=async({data})=>{
  try{self.postMessage({blob:await zip(data.files)});}catch(error){self.postMessage({error:error.message});}
};
