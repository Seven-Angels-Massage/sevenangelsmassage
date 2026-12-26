import test from 'node:test';
import assert from 'node:assert/strict';
import {dnsReaders} from './authority_dns.mjs';
const {question,decode,consensus,observe}=dnsReaders();
const zone='sevenangelsmassage.com',source='cloudflare.'+zone;
const u=n=>[n>>8&255,n&255],d=n=>[...u(n>>>16),...u(n)];
const name=s=>[...s.split('.').flatMap(l=>[l.length,...Buffer.from(l)]),0];
const signal=new AbortController().signal;
const kind=p=>p[p.length-14];
const host=p=>{let s=[],i=12;while(p[i]){const n=p[i++];s.push(Buffer.from(p.slice(i,i+n)).toString());i+=n;}return s.join('.');};
function answer(packet,{ip,aa=true,sign=true,old=false,tc=false,ttl,original}={}){
  const k=kind(packet),owner=host(packet),ptr=[192,12];
  ttl??=owner===zone&&k!==6?60:300;
  const rr=(t,data)=>[...ptr,...u(t),0,1,...d(ttl),...u(data.length),...data];
  const soa=[...name('hazel.ns.cloudflare.com'),...name('dns.cloudflare.com'),...Array(20).fill(1)];
  const value=k===6?soa:k===28?[38,6,71,0,...Array(11).fill(0),1]:ip??[104,21,65,87];
  const sec=Math.floor(Date.now()/1000);
  const sig=rr(46,[...u(k),13,3,...d(original??ttl),...d(sec+(old?-1:100)),...d(sec-200),1,2,...name(zone),...Array(64).fill(1)]);
  return Uint8Array.from([...packet.slice(0,2),128+(aa?4:0)+(tc?2:0),0,0,1,0,sign?2:1,0,0,0,0,
    ...name(owner),...u(k),0,1,...rr(k,value),...(sign?sig:[])]);
}
function wire(body,x){return new Response(answer(body,x),{headers:{'content-type':'application/dns-message'}});}
test('decode exact family, compressed owner and valid signature interval',()=>{
  for(const [k,val] of [['A','104.21.65.87'],['AAAA','2606:4700::1']]){
    const q=question(source,k,true);
    assert.deepEqual(decode(q,answer(q.packet)),[val]);
  }
});
for(const fault of ['aa','truncated','signature','expired','id','owner','pointer','trailing','cut','type']){
  test('reject DNS evidence on '+fault,()=>{
    const q=question(source,'A',true);
    let packet=answer(q.packet,{aa:fault!=='aa',sign:fault!=='signature',old:fault==='expired',tc:fault==='truncated'});
    if(fault==='id')packet[0]^=1;
    if(fault==='owner')packet[13]=98;
    if(fault==='pointer')packet[q.packet.length-10]=q.packet.length-11;
    if(fault==='trailing')packet=Uint8Array.from([...packet,0]);
    if(fault==='cut')packet=packet.slice(0,-1);
    if(fault==='type')packet[q.packet.length-8]=28;
    assert.throws(()=>decode(q,packet));
  });
}
test('two of three independent resolver responses suffice but dissent holds',async()=>{
  for(const fault of ['one','two','dissent']){
    let i=0;
    const req=consensus(source,'A',signal,async(url,{body,redirect})=>{
      assert.equal(redirect,'manual');i++;
      if(fault!=='dissent'&&i<=(fault==='one'?1:2))throw Error();
      return wire(body,{ip:[104,21,65,i===3&&fault==='dissent'?90:87],sign:false,aa:false});
    });
    if(fault==='one')assert.deepEqual(await req,['104.21.65.87']);
    else await assert.rejects(req);
  }
});
const bootstrap=async(url,{body})=>wire(body,{sign:false,aa:false,ip:[162,159,38,
  ['hazel','nick','ns1','ns2'].indexOf(host(body).split('.')[0])+1]});
test('four agreeing source rounds and direct signed publication on four servers',async()=>{
  const waits=[],calls=[];
  const query=async(ip,p)=>{calls.push([host(p),kind(p)]);return answer(p);};
  const data=await observe('start',signal,query,bootstrap,async ms=>waits.push(ms));
  assert.deepEqual(waits,[700,700,700]);assert.equal(calls.length,24);
  assert.equal(data.authority.names.length,2);
  assert.equal(data.authority.host,source);
  for(const type of [1,28]){
    assert.deepEqual(calls.filter(([,k])=>k===type).map(([name])=>name),Array(8).fill(source));
  }
  assert.equal(calls.filter(x=>x[1]===6).length,8);
  calls.length=0;
  const pub=await observe('publication',signal,query,bootstrap);
  assert.equal(calls.length,8);assert.equal(pub.authority.names.length,4);
  assert.ok(calls.every(x=>x[0]===zone));
});
test('never accept a dissenting nameserver or skip a changed final round',async()=>{
  let n=0;
  await assert.rejects(observe('start',signal,async(ip,p)=>{
    if(kind(p)===1&&++n===8)return answer(p,{ip:[104,21,65,90]});
    return answer(p);
  },bootstrap,async()=>{}));
  assert.equal(n,8);
});
test('one question per authority at a time, alternating its addresses on each round',async()=>{
  const active=new Set(),used=[];
  const multi=async(url,{body})=>{
    const n=host(body).startsWith('hazel.')?1:2;
    const a=answer(body,{sign:false,aa:false,ip:[162,159,38,n]});
    const b=answer(body,{sign:false,aa:false,ip:[162,159,38,n+2]});
    a[7]=2;
    return new Response(Uint8Array.from([...a,...b.slice(-16)]),{headers:{'content-type':'application/dns-message'}});
  };
  const query=async(ip,p)=>{
    assert.equal(active.has(ip),false);active.add(ip);
    if(kind(p)===1)used.push(ip.split('.').at(-1));
    await Promise.resolve();
    active.delete(ip);return answer(p);
  };
  await observe('start',signal,query,multi,async()=>{});
  assert.deepEqual(used,['1','2','3','4','1','2','3','4']);
});

test('signed routine source queries only authorities for the dedicated cloudflare name, despite one divergent NS bootstrap',async()=>{
  const names=[],queries=[];
  const bootstrapOnly=async(url,{body})=>{
    const name=host(body);
    assert.ok(['hazel.ns.cloudflare.com','nick.ns.cloudflare.com'].includes(name));
    names.push(name);
    const n=name.startsWith('hazel.')?1:2;
    return wire(body,{aa:false,sign:false,ip:[162,159,38,n+(names.filter(v=>v===name).length===3?5:0)]});
  };
  const r=await observe('source',signal,async(ip,p)=>{
    queries.push([host(p),kind(p)]);return answer(p);
  },bootstrapOnly);
  assert.equal(names.length,6);
  assert.equal(queries.length,6);
  assert.equal(r.authority.host,source);
  assert.equal(queries.some(([n])=>n==='www.'+zone),false);
  assert.equal(queries.filter(([n])=>n===source).length,4);
  assert.equal(r.authority.names.length,2);
  await assert.rejects(observe('source',signal,async(ip,p)=>answer(p,{aa:false}),bootstrap));
});

test('direct apex publication requires TTL 60 on the data and original signature',()=>{
  for(const kind of ['A','AAAA']){
    const q=question(zone,kind,true);
    for(const ttl of [0,1,59,61,300,900,65596]){
      assert.throws(()=>decode(q,answer(q.packet,{ttl,original:60})));
      assert.throws(()=>decode(q,answer(q.packet,{ttl:60,original:ttl})));
    }
    assert.equal(decode(q,answer(q.packet,{ttl:60,original:60})).length,1);
    const recursive=question(zone,kind,false);
    assert.equal(decode(recursive,answer(recursive.packet,{ttl:37,original:60})).length,1);
    const discovery=question(source,kind,true);
    assert.equal(decode(discovery,answer(discovery.packet,{ttl:300})).length,1);
  }
});
