// DNS only. The same wire codec is used by the Worker for recursive
// corroboration and by the Google witness for direct, nonrecursive checks.
export function dnsReaders(){
  const zone='sevenangelsmassage.com',source='cloudflare.'+zone;
  const cf=['hazel.ns.cloudflare.com','nick.ns.cloudflare.com'];
  const auth=[...cf,'ns1.desec.io','ns2.desec.org'];
  const resolvers=['dns.google','dns.quad9.net','dns.opendns.com'];
  const codes={A:1,SOA:6,AAAA:28};
  function requireDNS(ok){if(!ok)throw Error('DNS evidence held');}
  const equal=(x,y)=>JSON.stringify(x)===JSON.stringify(y);
  const n16=n=>[n>>8,n&255];
  function question(host,kind,direct){
    requireDNS([zone,source,...auth].includes(host)&&Object.hasOwn(codes,kind));
    const id=crypto.getRandomValues(new Uint16Array(1))[0];
    const qname=host.split('.').flatMap(s=>[s.length,...new TextEncoder().encode(s)]);
    const packet=Uint8Array.from([...n16(id),direct?0:1,0,0,1,0,0,0,0,0,1,...qname,0,
      ...n16(codes[kind]),0,1,0,0,41,4,208,0,0,128,0,0,0]);
    return {packet,id,host,kind,direct};
  }
  function decode(q,b){
    requireDNS(b instanceof Uint8Array&&b.length>=12&&b.length<=16384);
    let at=0;
    const take=()=>{requireDNS(at<b.length);return b[at++];};
    const word=()=>take()*256+take();
    function name(){
      let resume,parts=[],hops=0,size=0;
      for(;;){
        const n=take();
        if(!n)break;
        if(n>=192){
          const next=(n&63)*256+take();
          requireDNS(next>=12&&next<at-2&&++hops<=16);
          resume??=at;at=next;continue;
        }
        requireDNS(n<=63&&(size+=n+1)<=255&&at+n<=b.length);
        const s=String.fromCharCode(...b.subarray(at,at+n)).toLowerCase();
        requireDNS(/^[a-z0-9_-]+$/.test(s));parts.push(s);at+=n;
      }
      if(resume!==undefined)at=resume;
      return parts.join('.');
    }
    requireDNS(word()===q.id);
    const flags=word();
    requireDNS((flags&0xfa4f)===0x8000&&(!q.direct||(flags&1024))&&word()===1);
    const count=word(),ns=word(),ar=word(),type=codes[q.kind];
    requireDNS(count>0&&count+ns+ar<=256&&name()===q.host&&word()===type&&word()===1);
    // Exact DNS-only apex publication, never a recursive cache lifetime,
    // discovery subdomain, nameserver address or zone SOA.
    const publication=q.direct&&q.host===zone&&(type===1||type===28);
    const answers=[];let signed=false;
    for(let i=0;i<count+ns+ar;i++){
      const owner=name(),t=word(),klass=word(),ttl=word()*65536+word(),len=word(),end=at+len;
      requireDNS(end<=b.length);
      if(i>=count){if(t===41)requireDNS(owner===''&&ttl<0x1000000);at=end;continue;}
      requireDNS(owner===q.host&&klass===1);
      if(t===46){
        requireDNS(len>19&&word()===type);
        at+=2;
        const original=word()*65536+word();
        if(publication)requireDNS(original===60);
        const expires=word()*65536+word(),since=word()*65536+word(),now=Date.now()/1000;
        word();
        const signer=name();
        requireDNS(at<end&&since<=now&&now<expires&&(!q.direct||signer===zone));
        signed=true;at=end;continue;
      }
      requireDNS(t===type&&(!publication||ttl===60));
      if(t===1){requireDNS(len===4);answers.push(Array.from(b.subarray(at,end)).join('.'));at=end;}
      else if(t===28){
        requireDNS(len===16);
        const ip=Array.from({length:8},()=>word().toString(16)).join(':');
        answers.push(new URL('https://['+ip+']/').hostname.slice(1,-1));
      }else{
        const primary=name();name();requireDNS(at+20===end&&primary.endsWith('.ns.cloudflare.com'));
        answers.push(primary);at=end;
      }
    }
    requireDNS(at===b.length&&answers.length>0&&answers.length<=64&&new Set(answers).size===answers.length);
    if(q.direct)requireDNS(signed);
    return answers.sort();
  }
  async function consensus(host,kind,signal,send=fetch){
    const results=await Promise.all(resolvers.map(async server=>{
      const q=question(host,kind,false);
      try{
        const r=await send('https://'+server+'/dns-query',{method:'POST',redirect:'manual',signal,
          headers:{'content-type':'application/dns-message',accept:'application/dns-message'},body:q.packet});
        requireDNS(r.status===200&&!r.redirected&&r.headers.get('content-type')?.split(';')[0]==='application/dns-message');
        return decode(q,new Uint8Array(await r.arrayBuffer()));
      }catch{return null;}
    }));
    const good=results.filter(Boolean);
    // Only a nameserver address is bootstrapped by majority. A cached
    // source answer is diagnostic only, never a candidate or a write veto.
    const agreement=good.find(x=>good.filter(y=>equal(x,y)).length>=2);
    requireDNS(!signal.aborted&&agreement&&
      (auth.includes(host)||good.every(x=>equal(x,agreement))));
    return agreement;
  }
  async function corroborate(signal,send){
    const [A,AAAA]=await Promise.all(['A','AAAA'].map(k=>consensus(source,k,signal,send)));
    return {A,AAAA};
  }
  async function observe(mode,signal,query,send,pause=ms=>new Promise(resolve=>setTimeout(resolve,ms))){
    requireDNS(['start','source','publication'].includes(mode));
    const pub=mode==='publication',names=pub?auth:cf;
    const endpoints=await Promise.all(names.map(n=>consensus(n,'A',signal,send)));
    const targets=endpoints.flat();
    requireDNS(new Set(targets).size===targets.length&&endpoints.every(x=>x.length<=12));
    // A single DNS-only sample can trigger confirmation, never START.
    const rounds=mode==='start'?4:1;
    let first;
    for(let i=0;i<rounds;i++){
      if(i)await pause(700);
      requireDNS(!signal.aborted);
      // Each nameserver gets one connection at a time. Rotate through
      // its addresses across rounds without dropping a named authority.
      const rows=await Promise.all(endpoints.map(async list=>{
        const ip=list[i%list.length];
        const get=async(host,k)=>{
          const q=question(host,k,true);
          return decode(q,await query(ip,q.packet,signal));
        };
        const A=await get(pub?zone:source,'A');
        const AAAA=await get(pub?zone:source,'AAAA');
        if(!pub)await get(zone,'SOA');
        return {A,AAAA};
      }));
      first??=rows[0];requireDNS(rows.every(r=>equal(r,first)));
    }
    return {...first,authority:{mode,...(pub?{}:{host:source}),rounds,names}};
  }
  return {question,decode,consensus,corroborate,observe};
}
