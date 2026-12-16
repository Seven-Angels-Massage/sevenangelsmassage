// Private request adapter for ONE isolated signer session, no listener or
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
  if(v.op==='activate')return 'Activate '+names[v.to]+' after the freeze';
  if(v.op==='recover')return 'Recover '+names[v.from]+' to a frozen state';
  return 'Freeze '+names[v.from]+' before transfer to '+names[v.to];
}
function display(v){
  return '<h2>'+escape(description(v))+'</h2><p>'+escape(v.domain)+' • Apex A and AAAA only</p>'+
    '<p>Review both accounts for the same request. Compare the entire request fingerprint before confirming. '+
    'If anything differs, cancel. This does not approve a separate live speed test.</p>'+
    '<dl>'+Object.entries({'Role':v.role,'From':names[v.from],'To':names[v.to],
      'Current epoch':v.epoch,'Code revision':v.revision,'Broker object':v.objectId,
      'Request fingerprint':v.digest,'Expires (UTC)':new Date(v.expires).toISOString()})
      .map(([k,x])=>'<dt>'+k+'</dt><dd><code>'+escape(x)+'</code></dd>').join('')+'</dl>'+
    '<form method="post" action="/confirm">'+hidden('csrf',v.csrf)+hidden('digest',v.digest)+
    '<button name="decision" value="cancel">Cancel</button> '+
    '<button name="decision" value="approve">Confirm '+escape(v.role)+'</button></form>';
}
function fields(params,keys){
  check([...params].length===keys.length&&keys.every(k=>params.getAll(k).length===1));
  return Object.fromEntries(params);
}
const clear={'Set-Cookie':cookie+'=; Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age=0'};
export async function accountReview(settings,options){
  const {origin,provider}=settings;
  const api=await beginApproval(settings,options),ready=crypto.randomUUID();
  let next='/login';
  return async request=>{
    try{
      const url=new URL(request.url),path=next;
      next=null;
      check(url.origin===origin&&url.pathname===path);
      if(path==='/login'){
        check(request.method==='GET'&&!url.search);
        next='/callback/'+provider;
        return new Response(null,{status:303,headers:{...headers,Location:api.authorize,
          'Set-Cookie':cookie+'='+api.session+'; Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age=300'}});
      }
      const cookies=(request.headers.get('cookie')||'').split(';').map(s=>s.trim()).filter(s=>s.startsWith(cookie+'='));
      check(cookies.length===1&&cookies[0]===cookie+'='+api.session);
      if(path==='/callback/'+provider){
        check(request.method==='GET');
        // Google may return extra metadata, never use it for identity.
        const params=url.searchParams;
        if(provider==='google')for(const k of ['scope','authuser','prompt','hd','iss']){
          if(k==='iss'&&params.has(k))check(params.get(k)==='https://accounts.google.com');
          params.delete(k);
        }
        await api.callback(api.session,fields(params,['code','state']));
        next='/ready';
        return new Response(null,{status:303,headers:{...headers,Location:'/ready'}});
      }
      check(!url.search);
      if(path==='/ready'){
        check(request.method==='GET');
        next='/preview';
        return page('<p>Signed in with '+(provider==='github'?'GitHub':'Google')+
          '. Finish signing in on the other tab first. No approval has been granted.</p>'+
          '<form method="post" action="/preview">'+hidden('csrf',ready)+'<button>Review pending change</button></form>');
      }
      check(request.method==='POST'&&request.headers.get('Origin')===origin&&
        request.headers.get('Content-Type')?.split(';')[0]==='application/x-www-form-urlencoded');
      const data=await request.text();
      check(data.length<=512);
      const form=new URLSearchParams(data);
      if(path==='/preview'){
        check(fields(form,['csrf']).csrf===ready);
        const summary=await api.preview(api.session);
        next='/confirm';return page(display(summary));
      }
      check(path==='/confirm');
      const reply=fields(form,['csrf','digest','decision']);
      if(reply.decision==='cancel')return page('<p>Cancelled. This role did not sign.</p>',200,clear);
      const result=await api.confirm(api.session,{...reply,origin,method:request.method});
      // Private handoff to the installation coordinator. Never send a signature
      // or a provider credential through the browser. No retry on lost response.
      check(await options.deliver(result)===true);
      return page('<p>Confirmation received for this role. Check the broker receipt for the final outcome.</p>',200,clear);
    }catch{
      return page('<p>Approval stopped or delivery uncertain. Check the broker receipt before starting again.</p>',409,clear);
    }
  };
}
