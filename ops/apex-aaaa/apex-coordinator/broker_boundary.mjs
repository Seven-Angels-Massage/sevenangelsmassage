// Private service helpers. Neither operation creates authority or a listener.
// Only call consumeWake after authenticating the exact Actions envelope.
import {writerAllowed} from './broker_dispatch.mjs';

export function controllerAllowed(command){
  // The signed schema is verified separately. Stage claims and receipts
  // belong exclusively to private custody, never the general writer RPC.
  return writerAllowed(command)||command?.op==='probe-reserve'||
    /^(checkpoint|report|routine-report|notification|cycle)-/.test(command?.op);
}

export function consumeWake(storage,run,nonce,stamp,now=Math.floor(Date.now()/1000)){
  return storage.transactionSync(()=>{
    const kv=storage.kv,state=kv.get('apex-v1'),operator=kv.get('operator-ledger-v1');
    const ledger=kv.get('actions-wakes-v1');
    // An authenticated wake records replay metadata only. It never grants
    // permission to reserve a second operation or settle a pending write.
    if(state?.owner!=='actions'||(state.active!==null&&state.active?.actor!=='actions')||
       operator?.handoff!==null||
       operator.enrolled?.owner!=='actions'||!ledger||!Array.isArray(ledger.entries)||
       !Number.isSafeInteger(now)||!Number.isSafeInteger(ledger.last)||now<ledger.last||
       !Number.isSafeInteger(stamp)||stamp<now-30||stamp>now+5||
       typeof run!=='string'||!/^[1-9][0-9]{0,19}$/.test(run)||
       typeof nonce!=='string'||!/^[0-9a-f]{32}$/.test(nonce))return false;
    const entries=ledger.entries.filter(x=>x.until>=now);
    if(entries.length>=128||entries.some(x=>x.run===run||x.nonce===nonce))return false;
    entries.push({run,nonce,until:stamp+30});
    kv.put('actions-wakes-v1',{last:now,entries});
    return true;
  });
}
