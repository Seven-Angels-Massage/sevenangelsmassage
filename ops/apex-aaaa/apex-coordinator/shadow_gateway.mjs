// Isolated qualification only. Never deploy this gateway as a production
// writer. The binding can access exactly one synthetic coordinator object.
const ACTORS = [["actions","SHADOW_ACTIONS_TOKEN"],["northflank","SHADOW_NORTHFLANK_TOKEN"],["operator","SHADOW_OPERATOR_TOKEN"]];
const HEADERS = {"Cache-Control":"no-store","Content-Type":"application/json; charset=utf-8"};
function reply(status,body){return new Response(JSON.stringify(body),{status,headers:HEADERS});}
function same(a,b){
  if(typeof a!=="string"||typeof b!=="string"||a.length!==64||b.length!==64) return false;
  let diff=0;
  for(let i=0;i<64;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);
  return diff===0;
}
function authenticated(request,env) {
  const header=request.headers.get("Authorization")??"";
  if(!header.startsWith("Bearer "))return null;
  const presented=header.slice(7);
  const matches=ACTORS.filter(([,key])=>same(presented,env[key]));
  return matches.length===1?matches[0][0]:null;
}
async function boundedJson(request){
  if (!request.body) throw new Error("body required");
  const reader=request.body.getReader();
  const decoder=new TextDecoder("utf-8",{fatal:true});
  let bytes=0,text="";
  try{
    while(true){
      const {done,value}=await reader.read();
      if(done)break;
      bytes+=value.byteLength;
      if(bytes>8192){await reader.cancel();throw new Error("body too large");}
      text+=decoder.decode(value,{stream:true});
    }
    text+=decoder.decode();
    return JSON.parse(text);
  }finally{reader.releaseLock();}
}
function synthetic(command){
  // No client-selected object, live issue revision, or real DNS address.
  const fixtureKeys = ["4","25","32"];
  if(command===null||typeof command!=="object"||Array.isArray(command)||
     Object.hasOwn(command,"actor")||Object.hasOwn(command,"object")||
     (command.plan && Object.hasOwn(command.plan,"journal")))return false;
  if(command.control!==undefined){
    if(!command.control||Object.keys(command.control).length!==3||
      !fixtureKeys.every(k=>typeof command.control[k]?.revision==="string"&&
       /^2000-01-01T00:00:[0-5][0-9]Z$/.test(command.control[k].revision)))return false;
  }
  for(const cp of [command.ordinaryCheckpoint,command.plan?.ordinaryCheckpoint]){
    if(cp!==null&&cp!==undefined&&(!Array.isArray(cp.records)||
      !cp.records.every(r=>["192.0.2.10","192.0.2.20","2001:db8::10","2001:db8::20"].includes(r))))return false;
  }
  return true;
}
export default {
  async fetch(request,env){
    const url=new URL(request.url);
    if(!["/v1/fixture","/v1/fixture-instance","/v1/fixture-restart"].includes(url.pathname)||url.search||request.method!=="POST")return reply(404,{error:"not_found"});
    const actor=authenticated(request,env);
    if(!actor)return reply(401,{error:"unauthorized"});
    if(url.pathname!=="/v1/fixture"){
      if(actor!=="operator")return reply(403,{error:"operator_only"});
      const stub=env.SHADOW_LOCK.getByName("qualification-only-v1");
      if(url.pathname==="/v1/fixture-instance"){
        try{return reply(200,{fixture:true,instance:await stub.fixtureInstance()});}
        catch{return reply(503,{error:"instance_unavailable"});}
      }
      try{await stub.restartFixture();return reply(500,{error:"unexpected_restart_return"});}
      catch{return reply(503,{fixture:true,restart_requested:true});}
    }
    let command;
    try{command=await boundedJson(request);}catch{return reply(400,{error:"invalid_body"});}
    if(!synthetic(command))return reply(400,{error:"non_fixture_input"});
    // No provider credentials, external fetches, cron or public mutation
    // route outside this test command endpoint. Tokens are temporary.
    const stub=env.SHADOW_LOCK.getByName("qualification-only-v1");
    try{
      const result=await stub.apply(actor,command);
      return reply(200,{fixture:true,result});
    }catch(e){
      // Return no internal details or secrets. Expected rejections are
      // verified by subsequent status calls in the qualification client.
      return reply(409,{fixture:true,error:"rejected"});
    }
  }
};
