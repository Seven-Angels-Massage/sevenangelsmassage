// Private setup and read-only rollback issuer.
import {reviewedIdentity,reviewedPin} from "./recovery_binding.mjs";
import {recoveryService} from "./recovery_service.mjs";
import {createPrivateKey, createPublicKey, createHash, randomBytes, timingSafeEqual} from 'node:crypto';
import {Buffer} from 'node:buffer';

export const owner=235253333, org='Seven-Angels-Massage';
export const repo='https://github.com/'+org+'/sam-apex-recovery';
export const appName='SAM Apex Standby Vault';
export const slot='sam-standby-vault-v1';
export const check=ok=>{if(!ok) throw Error('Standby held');};
export const hash=x=>createHash('sha256').update(x).digest('hex');
export const nonce=()=>randomBytes(32).toString('hex');
export const valid=x=>typeof x==='string' && /^[a-f0-9]{64}$/.test(x) && !/^0+$/.test(x);
export const match=(a,b)=>valid(a)&&valid(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
export const appId=id=>Number.isSafeInteger(id)&&id>0&&id!==6257558&&id!==6264634;

async function wrapper(env){
  const raw=Buffer.from(env.STANDBY_WRAP,'base64');
  try{
    check(raw.length===32 && raw.toString('base64')===env.STANDBY_WRAP &&
      raw.some(v=>v!==0) && match(hash(raw),env.WRAP_DIGEST));
    return await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);
  }finally{raw.fill(0);}
}
export async function verifyWrapper(env){await wrapper(env);}
function params(env,objectId,kind,id,pin,iv){
  check(valid(objectId)&&valid(pin)&&iv instanceof Uint8Array&&iv.byteLength===12);
  const context=[slot,kind,objectId,owner,repo,appName,env.ORIGIN,env.AUD,env.OWNER_UUID,
    env.PRIMARY_PIN,env.WRAP_DIGEST,id,pin];
  return {name:'AES-GCM',iv,additionalData:Buffer.from(JSON.stringify(context))};
}
async function seal(env,objectId,kind,id,pin,plain){
  try{
    const iv=crypto.getRandomValues(new Uint8Array(12));
    const data=await crypto.subtle.encrypt(params(env,objectId,kind,id,pin,iv),await wrapper(env),plain);
    return {id,pin,iv,data};
  }finally{plain.fill(0);}
}
async function open(env,objectId,kind,row){
  const {id,pin,iv,data}=row;
  check(data instanceof ArrayBuffer && data.byteLength<=8208);
  return Buffer.from(await crypto.subtle.decrypt(params(env,objectId,kind,id,pin,iv),await wrapper(env),data));
}
export async function canary(env,objectId){
  const sample=randomBytes(32);
  return seal(env,objectId,'trial',0,hash(sample),sample);
}
export async function verifyCanary(env,objectId,row){
  const raw=await open(env,objectId,'trial',row);
  try{check(row.id===0&&match(hash(raw),row.pin));}finally{raw.fill(0);}
}
function parse(raw){
  const key=createPrivateKey({key:raw,format:'pem'});
  check(key.asymmetricKeyType==='rsa' && key.asymmetricKeyDetails.modulusLength>=2048 &&
    key.asymmetricKeyDetails.publicExponent===65537n);
  const peer=createPublicKey(key);
  return {key,peer,pin:hash(peer.export({type:'spki',format:'der'}))};
}
export async function sealApp(env,objectId,app){
  const p=app.permissions;
  check(appId(app.id)&&app.name===appName&&app.slug==='sam-apex-standby-vault'&&
    app.html_url==='https://github.com/apps/'+app.slug&&app.external_url===repo&&
    app.owner?.id===owner&&app.owner.login===org&&app.owner.type==='Organization'&&
    (app.public===false||app.public===undefined)&&Array.isArray(app.events)&&app.events.length===0&&
    p?.contents==='write'&&p.metadata==='read'&&Object.keys(p).length===2);
  // GitHub may omit visibility. The ciphertext stays quarantined pending independent review.
  check(typeof app.pem==='string'&&app.pem.length>=1024&&app.pem.length<=8192&&
    /^-----BEGIN RSA PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END RSA PRIVATE KEY-----\r?\n?$/.test(app.pem));
  const raw=Buffer.from(app.pem);
  try{
    const {pin}=parse(raw);
    check(valid(env.PRIMARY_PIN)&&pin!==env.PRIMARY_PIN);
    return await seal(env,objectId,'standby',app.id,pin,raw);
  }finally{raw.fill(0);}
}
// Internal random challenge only. No caller-supplied data is signed.
export async function prove(env,objectId,row,id,pin){
  check(appId(id)&&row.id===id&&match(pin,row.pin)&&pin!==env.PRIMARY_PIN);
  const raw=await open(env,objectId,'standby',row);
  try{
    const pair=parse(raw);
    check(match(pair.pin,pin));
    const alg={name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'};
    const key=pair.key.toCryptoKey(alg,false,['sign']);
    const peer=pair.peer.toCryptoKey(alg,true,['verify']);
    const challenge=Buffer.from(slot+'\n'+nonce());
    check(!key.extractable && await crypto.subtle.verify(alg,peer,
      await crypto.subtle.sign(alg,key,challenge),challenge));
  }finally{raw.fill(0);}
}

// Private rollback issuer only. The service fixes the app and installation
// from the reviewed SPKI. No unwrapped handle crosses the RPC boundary.
export function standbyReader(env,objectId,row,until){
  return standbyService(env,objectId,row,until);
}
export function scopedStandby(env,objectId,row,until,policy){
  return standbyService(env,objectId,row,until,policy);
}
async function standbyService(env,objectId,row,until,policy){
  const pin=reviewedPin('rollback');
  check(row.id===reviewedIdentity('rollback',pin).app&&match(row.pin,pin)&&
    match(env.PRIMARY_PIN,reviewedPin('enrollment')));
  const raw=await open(env,objectId,'standby',row);
  try{
    const pair=parse(raw);
    check(match(pair.pin,pin));
    const algorithm={name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'};
    const start=Date.now();
    check(Number.isSafeInteger(until)&&until>start&&until-start<=300000);
    return await recoveryService({role:'rollback',allowWrite:policy?.write??false,
      expectedHead:policy?.head,expectedBlob:policy?.blob,
      key:pair.key.toCryptoKey(algorithm,false,['sign']),
      publicKey:pair.peer.toCryptoKey(algorithm,true,['verify']),
      send(url,options){
        if(options.method==='POST'){
          const now=Date.now();
          check(start<=now&&now<until);
        }
        return policy?policy.send(url,options):fetch(url,options);
      }});
  }finally{raw.fill(0);}
}
