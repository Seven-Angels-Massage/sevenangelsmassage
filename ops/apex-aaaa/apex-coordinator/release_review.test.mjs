import test from 'node:test';
import assert from 'node:assert/strict';
import {reservationFloor} from './release_review.mjs';
const at=Date.UTC(2026,11,20,12),end=at/60000;
const sample=(values,t=at)=>({checked_at:new Date(t).toISOString(),probe_minutes:values});
test('overlapping observations count the strongest minute once and retain minute 63',()=>{
  const old=sample({[end-64]:30,[end-63]:17,[end-5]:8},at-5*60000);
  const recent=sample({[end-5]:10,[end]:240});
  assert.deepEqual(reservationFloor([recent,old,recent],at),
    {minimum:267,observed:3,unknown:61,overLimit:true,canImport:false});
});
test('a quiet interval, exact limit and even 64 observations cannot authorize an import',()=>{
  for(const values of [{},{[end]:250},Object.fromEntries(Array.from({length:64},(_,i)=>[end-i,1]))]){
    const result=reservationFloor([sample(values)],at);
    assert.equal(result.canImport,false);assert.equal(result.overLimit,false);
    assert.equal(result.unknown,64-Object.keys(values).length);
  }
});
test('future or invalid reservations fail closed',()=>{
  for(const data of [sample({[end+1]:1}),sample({[end]:0}),sample({[end]:1.2}),sample({},at+1),
    sample({bad:2}),sample({[end]:251}),sample(null)])assert.throws(()=>reservationFloor([data],at));
});
