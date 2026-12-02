import {siteHeaders} from "../lib/sam-http.mjs";
import {standbyHeaders} from "../lib/standby-release.mjs";

function respond(response,request){return standbyHeaders(siteHeaders(response,request,"netlify"));}

// The CDN serves real approved static files first. Unknown, private, or
// unmirrored keys never trigger an R2 request or expose an archive.
export const config={path:["/r2","/r2/*"],preferStatic:true};

export default function handler(request){
  if(!["GET","HEAD"].includes(request.method)){
    return respond(new Response(null,{status:405,headers:{allow:"GET, HEAD","cache-control":"no-store"}}),request);
  }
  return respond(new Response("Not Found",{status:404,headers:{"content-type":"text/plain; charset=utf-8","cache-control":"public, max-age=60","netlify-cdn-cache-control":"public, durable, max-age=60","x-sam-upstream":"local-backup"}}),request);
}
