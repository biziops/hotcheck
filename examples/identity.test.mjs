import test from 'node:test'
import assert from 'node:assert/strict'
import {identitySmoke} from './identity.mjs'
for (const mode of ['ok','deny-role','wrong-account','archive-failure','foreign-org','read-drift']) {
 test(mode,async()=>{
 const actions=[]
 const ref='hc-test1234',id='test-id',label=ref+' updated'
 const call=async(n,a)=>{
  actions.push(a.action)
  if(n==='platform_user'){
   if(a.action==='create')return {id,displayName:ref,email:mode==='wrong-account'?'other':a.email,emailConfirmed:false}
   if(a.action==='get')return {id,displayName:mode==='read-drift'?ref:label}
   if(a.action==='delete')return {id,deleted:true}
   return {}
  }
  const r={tenantRef:ref,userId:id}
  switch(a.action){
   case 'create':return mode==='foreign-org'?{}:r
   case 'get':return {...r,displayName:label}
   case 'set_member_role':return mode==='deny-role'?{}:{...r,role:a.role}
   case 'members':return {members:[{...r,role:'billing'}]}
   case 'remove_member':return {...r,status:'suspended'}
   case 'archive':return mode==='archive-failure'?{}:{...r,status:'suspended'}
   default:return r
  }
 }
 if(mode==='ok')assert.ok((await identitySmoke(call,ref)).membership)
 else await assert.rejects(identitySmoke(call,ref))
 assert.equal(actions.includes('delete'),mode!=='wrong-account')
 assert.equal(actions.includes('archive'),!['wrong-account','foreign-org'].includes(mode))
 assert.equal(actions.includes('remove_member'),['ok','deny-role','archive-failure'].includes(mode))
 })
}
