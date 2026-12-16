// Offline packaging for the existing source-in-environment Node launcher.
// Emit source only, without reading credentials or operating a service.
const {readFileSync}=require('node:fs');
const {join}=require('node:path');
const {dnsReaders}=require('../apex-coordinator/authority_dns.mjs');
function bundle(){
  const src=readFileSync(join(__dirname,'probe.cjs'),'utf8');
  const include='const {dnsReaders}=require("../apex-coordinator/authority_dns.mjs");';
  if(src.split(include).length!==2)throw Error('unexpected import');
  const code=src.replace(include,()=>dnsReaders.toString());
  if(Buffer.byteLength(code)>32000)throw Error('source too large');
  return code;
}
if(require.main===module)process.stdout.write(bundle());
module.exports={bundle};
