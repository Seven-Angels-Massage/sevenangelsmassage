// Private request adapter for one isolated Access session, no listener or
// public route. Host must restrict ingress, route each opaque session to
// exactly one instance, expire abandoned sessions and suppress request logs.
import {beginApproval} from './account_approval.mjs';

const check=ok=>{if(!ok)throw Error('review held');};
const cookie='__Host-sam-apex';
const headers={
  'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY',
  'Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
  'X-Content-Type-Options':'nosniff','Content-Type':'text/html; charset=utf-8'
};
const escape=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
  .replaceAll('"','&quot;').replaceAll("'",'&#39;');
const page=(body,status=200,extra={})=>new Response('<!doctype html><html lang="en"><meta charset="utf-8">'+
  '<meta name="viewport" content="width=device-width, initial-scale=1"><title>SAM • Controller review</title>'+
  '<main><h1>SAM · Apex controller review</h1>'+body+'</main></html>',{status,headers:{...headers,...extra}});
const hidden=(name,value)=>'<input type="hidden" name="'+name+'" value="'+escape(value)+'">';
const names={actions:'GitHub Actions',northflank:'Northflank'};
function description(v){
  if(v.op==='enroll-actions')return 'Register GitHub Actions with writing disabled';
  if(v.from==='actions'&&v.to==='actions')return v.op==='freeze'?
    'Freeze GitHub Actions for credential replacement':
    'Restore GitHub Actions with fresh credentials and writing disabled';
  if(v.op==='activate')return 'Activate '+names[v.to]+' after the freeze';
  if(v.op==='recover')return 'Recover '+names[v.from]+' to a frozen state';
  return 'Freeze '+names[v.from]+' before transfer to '+names[v.to];
}
function display(v){
  return '<h2>'+escape(description(v))+'</h2><p>'+escape(v.domain)+' • Apex A and AAAA only</p>'+
    '<p>Check the domain, operation and controller direction. Independent verification is required after you confirm. '+
    'If anything differs, cancel. This does not approve a separate live speed test.</p>'+
    '<dl>'+Object.entries({'From':names[v.from],'To':names[v.to],
      'Current epoch':v.epoch,'Code revision':v.revision,'Broker object':v.objectId,
      'Request fingerprint':v.digest,'Expires (UTC)':new Date(v.expires).toISOString()})
      .map(([k,x])=>'<dt>'+k+'</dt><dd><code>'+escape(x)+'</code></dd>').join('')+'</dl>'+
    '<form method="post" action="/confirm">'+hidden('csrf',v.csrf)+hidden('digest',v.digest)+
    '<button name="decision" value="cancel">Cancel</button> '+
    '<button name="decision" value="approve">Confirm this change</button></form>';
}
function fields(params,keys){
  check([...params].length===keys.length&&keys.every(k=>params.getAll(k).length===1));
  return Object.fromEntries(params);
}
const clear={'Set-Cookie':cookie+'=; Secure; HttpOnly; Path=/; SameSite=Strict; Max-Age=0'};
export async function accountReview(settings,options){
  const {origin}=settings;
  const api=await beginApproval(settings,options),ready=crypto.randomUUID();
  let next='/';
  return async (request,ctx)=>{
    try{
      const url=new URL(request.url),path=next;
      next=null;
      check(url.origin===origin&&url.pathname===path);
      check(!url.search);
      if(path==='/'){
        check(request.method==='GET');
        await api.start(ctx);
        next='/preview';
        return page('<p>Signed in through Cloudflare Access. No change has been approved.</p>'+
          '<form method="post" action="/preview">'+hidden('csrf',ready)+'<button>Review pending change</button></form>',200,
          {'Set-Cookie':cookie+'='+api.session+'; Secure; HttpOnly; Path=/; SameSite=Strict; Max-Age=300'});
      }
      const cookies=(request.headers.get('cookie')||'').split(';').map(s=>s.trim()).filter(s=>s.startsWith(cookie+'='));
      check(cookies.length===1&&cookies[0]===cookie+'='+api.session);
      check(request.method==='POST'&&request.headers.get('Origin')===origin&&
        request.headers.get('Content-Type')?.split(';')[0]==='application/x-www-form-urlencoded');
      const reader=request.body.getReader(),bytes=new Uint8Array(512);
      let count=0;
      for(;;){
        const {done,value}=await reader.read();
        if(done)break;
        if(count+value.length>bytes.length){void reader.cancel().catch(()=>{});throw Error('oversize');}
        bytes.set(value,count);count+=value.length;
      }
      const data=new TextDecoder('utf-8',{fatal:true}).decode(bytes.subarray(0,count));
      const form=new URLSearchParams(data);
      if(path==='/preview'){
        check(fields(form,['csrf']).csrf===ready);
        const summary=await api.preview(ctx);
        next='/confirm';return page(display(summary));
      }
      check(path==='/confirm');
      const reply=fields(form,['csrf','digest','decision']);
      if(reply.decision==='cancel')return page('<p>Cancelled. No approval was sent.</p>',200,clear);
      const result=await api.confirm(ctx,{...reply,origin,method:request.method});
      // Private handoff to the installation coordinator. Never send a signature
      // or a provider credential through the browser. No retry on lost response.
      check(await options.deliver(result)===true);
      return page('<p>Request submitted for independent verification. Check the broker receipt for the final outcome.</p>',200,clear);
    }catch{
      return page('<p>Approval stopped or delivery uncertain. Check the broker receipt before starting again.</p>',409,clear);
    }
  };
}
