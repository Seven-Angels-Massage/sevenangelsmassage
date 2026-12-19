import test from 'node:test';
import assert from 'node:assert/strict';
import {isolatedRecoveryGrant,reviewedRecoveryGrant,recoveryGrant} from './recovery_binding.mjs';
const cases=[
  ['enrollment','32ea6ba360d3234eed232dee8fb7fe618b92fa3771127921aa6cacbeb276fea2',
   'ae486a953b5797b4106ca4958742446b9c650b0da72155afae30592abbda5f6a'],
  ['rollback','550325acb30250b4e596e581b782a918a5de83dd96153d233d3ac1bde1018f23',
   '36a0fef89f8da7d30b9dec1d6f2e3d907ad67d32a500f47176d1ae9cc19515fa']
];
for(const [role,pin,grant] of cases){
  test('reviewed '+role+' grant matches independent rollback review',async()=>{
    const env={APEX_RECOVERY_ROLE:role,APEX_RECOVERY_KEY_PIN:pin,APEX_PRIVATE_ADMISSION:'disabled'};
    assert.equal(await isolatedRecoveryGrant(env),grant);
    assert.equal(await recoveryGrant(pin)===grant,role==='enrollment');
    assert.throws(()=>isolatedRecoveryGrant({...env,APEX_PRIVATE_ADMISSION:'active'}));
    await assert.rejects(reviewedRecoveryGrant(role,cases.find(x=>x[0]!==role)[1]));
    await assert.rejects(reviewedRecoveryGrant(role,'a'.repeat(64)));
  });
}
test('no implicit standby, caller-chosen role or prototype fallback',async()=>{
  assert.throws(()=>isolatedRecoveryGrant({APEX_RECOVERY_KEY_PIN:cases[1][1]}));
  for(const role of ['primary','standby','constructor','__proto__',null,{},0])
    await assert.rejects(reviewedRecoveryGrant(role,cases[0][1]));
});
