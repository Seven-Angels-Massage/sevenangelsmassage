import {authenticate,check,endpoint} from './link_auth.mjs';
const headers={'cache-control':'no-store','x-robots-tag':'noindex'};
export default {async fetch(req,e){
  try{
    check(req.url===endpoint&&req.method==='POST'&&req.headers.get('content-type')==='application/json'&&
      /^[12]\d\d$/.test(req.headers.get('content-length'))&&!req.headers.has('content-encoding'));
    const auth=req.headers.get('authorization');
    check(auth?.startsWith('Bearer '));
    const token=auth.slice(7),body=await req.text();
    await authenticate(body,token,e);
    const {status,proof}=await e.PRIVATE.prove(body,token);
    check([423,409].includes(status)&&/^[a-f0-9]{128}$/.test(proof));
    return new Response(null,{status,headers:{...headers,'x-sam-proof':proof}});
  }catch{return new Response(null,{status:404,headers});}
}};
