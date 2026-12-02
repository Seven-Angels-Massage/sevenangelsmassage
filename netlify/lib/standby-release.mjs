// Release marker shared by build output and native Functions.
export const STANDBY_RELEASE = "sam-independent-standby-v1";
export function standbyHeaders(response){
  const headers = new Headers(response.headers);
  headers.set("x-sam-standby-release",STANDBY_RELEASE);
  return new Response(response.body,{status:response.status,headers});
}
