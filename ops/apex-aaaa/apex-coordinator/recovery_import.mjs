// Node 24 trusted issuer only. No HTTP handler, disk access, environment
// variables or generic signing operation. The vault adapter supplies a
// disposable, exclusively owned Buffer. Do not bind this module to a broker.
import {Buffer} from 'node:buffer';
import {createHash,createPrivateKey,createPublicKey} from 'node:crypto';
import {app,installation,repository} from './recovery_binding.mjs';
import {qualifyRecoveryRead,recoveryService} from './recovery_service.mjs';
import {check,exact} from './native_inventory.mjs';

const algorithm={name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'};
const header=Buffer.from('-----BEGIN RSA PRIVATE KEY-----');
const footer=Buffer.from('-----END RSA PRIVATE KEY-----');
function consume(pem,review){
  try{
    check(Buffer.isBuffer(pem)&&pem.buffer instanceof ArrayBuffer&&pem.length>=1024&&pem.length<=8192);
    check(exact(review,['app','installation','repository','fingerprint','blob'])&&
      review.app===app&&review.installation===installation&&review.repository===repository&&
      typeof review.blob==='string'&&/^[a-f0-9]{40}$/.test(review.blob)&&!/^0+$/.test(review.blob)&&
      typeof review.fingerprint==='string'&&/^[A-Za-z0-9+/]{43}=$/.test(review.fingerprint));
    let n=pem.length;
    if(pem[n-1]===10)n--;
    if(pem[n-1]===13)n--;
    check(pem.indexOf(header)===0&&pem.lastIndexOf(header)===0&&
      pem.indexOf(footer)===n-footer.length&&pem.indexOf(45,header.length)===n-footer.length);
    const handle=createPrivateKey({key:pem,format:'pem'});
    check(handle.asymmetricKeyType==='rsa'&&handle.asymmetricKeyDetails.modulusLength>=2048&&
      handle.asymmetricKeyDetails.publicExponent===65537n);
    const peer=createPublicKey(handle);
    const digest=createHash('sha256').update(peer.export({type:'spki',format:'der'})).digest();
    check(digest.toString('base64')===review.fingerprint);
    return {key:handle.toCryptoKey(algorithm,false,['sign']),
      publicKey:peer.toCryptoKey(algorithm,true,['verify']),
      expectedPin:digest.toString('hex'),expectedBlob:review.blob};
  }finally{
    if(Buffer.isBuffer(pem))pem.fill(0);
  }
}

// The host verifies full selection, recovery lock, pin and fresh checkpoint
// independently. Neither review nor transport may originate with a controller.
// No key or token is returned. The receipt never grants write authority.
export async function qualifyImportedRecovery(pem,review,window){
  try{
    const inputs=consume(pem,review);
    // Enforce the sealed host deadline again immediately before each
    // issuance. Never prevent retirement or the denial check on timeout.
    if(window!==undefined){
      const {from,until}=window;
      check(Number.isSafeInteger(from)&&Number.isSafeInteger(until)&&until>from&&until-from<=300000);
      inputs.send=(url,options)=>{
        if(options.method==='POST'){
          const now=Date.now();
          check(now>=from&&now<until);
        }
        return fetch(url,options);
      };
    }
    return await qualifyRecoveryRead(inputs);
  }catch{
    throw Error('Recovery import or qualification held');
  }
}

// Only for a trusted, private issuer. No handle or installer crosses the
// service binding. No controller-supplied transport, URL, key or privilege.
export async function importedReader(pem,review,until){
  const credentials=consume(pem,review);
  const start=Date.now();
  check(Number.isSafeInteger(until)&&until>start&&until-start<=300000);
  const send=(url,options)=>{
    if(options.method==='POST'){
      const now=Date.now();
      check(now>=start&&now<until);
    }
    return fetch(url,options);
  };
  return recoveryService({...credentials,send,allowWrite:false});
}

// Local to the separately composed issuer. Never used by importedReader.
export async function scopedPrimary(pem,review,policy){
  const credentials=consume(pem,review);
  return recoveryService({...credentials,role:'enrollment',allowWrite:policy.write,
    expectedHead:policy.head,send:policy.send});
}
