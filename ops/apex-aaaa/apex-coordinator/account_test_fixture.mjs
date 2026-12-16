import {pairApprovals} from './account_pair.mjs';
export const inputs=html=>Object.fromEntries([...html.matchAll(/type="hidden" name="(\w+)" value="([^"]+)"/g)].map(m=>[m[1],m[2]]));
// Test only. Separate ephemeral roles, mock HTTPS replies, no external account.
import {accountReview} from './account_review.mjs';
import {accountBinding,beginApproval} from './account_approval.mjs';
import {createHash,randomBytes} from 'node:crypto';
import assert from 'node:assert/strict';
const random=()=>randomBytes(32).toString('hex');
export async function simulatedAccounts(objectId=random(),clock=Date.now){
  const bindings={APEX_OPERATOR_OBJECT_ID:objectId,APEX_REVIEWED_REVISION:'3'.repeat(40)},handles={},settings={};
  for(const provider of ['github','google']){
    const pair=await crypto.subtle.generateKey('Ed25519',false,['sign','verify']);
    const pin=Buffer.from(await crypto.subtle.exportKey('raw',pair.publicKey)).toString('hex');
    handles[provider]=pair.privateKey;
    const cfg={provider,pin,clientId:'mock-'+provider,clientSecret:random(),owner:provider==='github'?'812':'fixture',
      objectId,origin:'https://'+provider+'.example.invalid',bindings};
    bindings['APEX_OPERATOR_'+provider.toUpperCase()+'_BINDING']=await accountBinding(cfg);
    settings[provider]=cfg;
  }
  const pins={...bindings,APEX_OPERATOR_APPROVAL_PUBLIC_KEY:settings.github.pin,
    APEX_OPERATOR_VERIFIER_PUBLIC_KEY:settings.google.pin};
  async function flow(provider,review,fault='',browser){
    const cfg=settings[provider],git=provider==='github';
    const send=async(url,options)=>{
      assert.equal(options.redirect,'error');
      assert.equal(options.credentials,'omit');
      if(options.method==='POST'){
        assert.equal(url,git?'https://github.com/login/oauth/access_token':'https://oauth2.googleapis.com/token');
        assert.equal(options.body.get('client_secret'),cfg.clientSecret);
        assert.equal(options.body.get('code'),'mock-code');
        assert.equal(options.body.get('redirect_uri'),params.get('redirect_uri'));
        assert.equal(createHash('sha256').update(options.body.get('code_verifier')).digest('base64url'),
          params.get('code_challenge'));
        if(fault==='network')throw Error('private mock token');
        return Response.json({access_token:'mock-access',scope:fault==='scope'?'repo':git?'':'openid',
          token_type:'bearer',...(fault==='refresh'?{refresh_token:'mock'}:{})});
      }
      assert.equal(url,git?'https://api.github.com/user':'https://openidconnect.googleapis.com/v1/userinfo');
      assert.equal(options.headers.Authorization,'Bearer mock-access');
      return Response.json(git?{id:fault==='owner'?810:812,type:fault==='bot'?'Bot':'User'}:
        {sub:fault==='owner'?'somebodyelse':'fixture'}, {status:fault==='status'?401:200});
    };
    const options={handle:handles[provider],review,clock,send};
    let params;
    if(browser){
      const handle=await accountReview(cfg,{...options,deliver:browser.deliver});
      const login=await handle(new Request(cfg.origin+'/login'));
      assert.equal(login.status,303);
      params=new URL(login.headers.get('location')).searchParams;
      const cookie=login.headers.get('set-cookie').split(';')[0],origin=cfg.origin;
      const get=(path,c=cookie)=>handle(new Request(origin+path,{headers:{cookie:c}}));
      const post=(path,data,o=origin)=>handle(new Request(origin+path,{method:'POST',body:new URLSearchParams(data),
        headers:{cookie,origin:o}}));
      const callback='/callback/'+provider+'?code=mock-code&state='+params.get('state');
      return {get,post,callback,login};
    }
    const api=await beginApproval(cfg,options);
    const url=new URL(api.authorize);
    params=url.searchParams;
    assert.equal(url.origin,git?'https://github.com':'https://accounts.google.com');
    assert.equal(params.get('code_challenge_method'),'S256');
    assert.equal(params.get('scope'),git?null:'openid');
    for(const forbidden of [cfg.clientSecret,api.session])assert.ok(!api.authorize.includes(forbidden));
    const reply={code:'mock-code',state:params.get('state')};
    const login=()=>api.callback(api.session,reply);
    const preview=async()=>{
      const {digest,csrf}=await api.preview(api.session);
      return {digest,csrf,method:'POST',origin:cfg.origin,decision:'approve'};
    };
    return {api,login,preview,reply};
  }
  async function sign(body){
    let envelope;
    const channel=await pairApprovals(body,async x=>{envelope=x;return true;},clock);
    await Promise.all(['github','google'].map(async provider=>{
      const deliver=provider==='github'?channel.approval:channel.verification;
      const {get,post,callback}=await flow(provider,async()=>body,'',{deliver});
      assert.equal((await get(callback)).status,303);
      const ready=await (await get('/ready')).text();
      const html=await (await post('/preview',inputs(ready))).text();
      const r=await post('/confirm',{...inputs(html),decision:'approve'});
      assert.equal(r.status,200);
    }));
    assert.ok(envelope);
    return envelope;
  }
  return {pins,settings,flow,sign};
}
