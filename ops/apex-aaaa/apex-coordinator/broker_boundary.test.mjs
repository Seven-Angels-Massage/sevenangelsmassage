import test from 'node:test';
import assert from 'node:assert/strict';
import {controllerAllowed,consumeWake} from './broker_boundary.mjs';

test('no direct stage execution or fabricated receipts on general writer channel',()=>{
  for(const op of ['begin-stage','receipt','guard','dispatch','freeze','activate','recover','finish'])
    assert.equal(controllerAllowed({op}),false);
  for(const op of ['status','observe','reserve','complete','report-get','cycle-record','probe-reserve'])
    assert.equal(controllerAllowed({op}),true);
});
test('wake admission requires incumbent and durable bounded replay protection',()=>{
  const db=new Map([['apex-v1',{owner:'actions',active:null}],
    ['operator-ledger-v1',{enrolled:{owner:'actions'},handoff:null}]]);
  const open=()=>({transactionSync:fn=>fn(),kv:{get:k=>structuredClone(db.get(k)),put:(k,v)=>db.set(k,structuredClone(v))}});
  const run=(id='1',n='a',t=100,clock=100)=>consumeWake(open(),id,n.repeat(32),t,clock);
  assert.equal(run(),false);
  db.set('actions-wakes-v1',{last:0,entries:[]});
  assert.equal(run(),true);
  assert.equal(run('2','a'),false);
  assert.equal(run('1','b'),false);
  assert.equal(run('2','b',99,99),false);
  assert.equal(run('2','b',69),false);
  assert.equal(run('2','b',106),false);
  db.get('apex-v1').owner='northflank';
  assert.equal(run('2','b'),false);
  db.get('apex-v1').owner='actions';
  db.get('operator-ledger-v1').handoff={};
  assert.equal(run('2','b'),false);
});
