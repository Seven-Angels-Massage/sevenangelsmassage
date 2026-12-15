import {DatabaseSync} from 'node:sqlite';
import {exercise} from './native_fixture.mjs';
let raw='';
for await(const part of process.stdin)raw+=part;
const v=JSON.parse(raw);
for(const actor of ['actions','northflank'])for(const fault of ['','tamper','lost','mismatch',...(actor==='actions'&&v.wakes?['wake']:[])]){
  const db=new DatabaseSync(':memory:');
  db.exec('CREATE TABLE kv(k TEXT PRIMARY KEY,v TEXT)');
  const storage={kv:{
    get:k=>{const row=db.prepare('SELECT v FROM kv WHERE k=?').get(k);return row&&JSON.parse(row.v);},
    put:(k,v)=>db.prepare('INSERT OR REPLACE INTO kv VALUES(?,?)').run(k,JSON.stringify(v))
  },sql:{exec(q,...args){const stmt=db.prepare(q);if(!q.startsWith('SELECT'))stmt.run(...args);return {toArray:()=>stmt.all(...args)};}},
  transactionSync(fn){db.exec('BEGIN');try{const v=fn();db.exec('COMMIT');return v;}catch(e){db.exec('ROLLBACK');throw e;}}};
  const result=await exercise(storage,fault==="wake"?v:(v.independent??v),actor,fault,actor==='northflank'?5:0);
  if(!fault&&actor==='northflank'&&result.reads>=156)throw Error('no concurrent reads shared');
  if(result.scheduled)console.log('scheduled '+JSON.stringify(result.scheduled));
  if(fault==='wake')console.log('receipts '+JSON.stringify(result.receipts));
  else console.log(result);
  db.close();
}
console.log('native verified');
