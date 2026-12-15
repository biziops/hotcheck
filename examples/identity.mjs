// Supply an authenticated MCP adapter. Never log call arguments or raw replies.
export const identitySmoke = async (call,ref)=>{
 const check=(ok,step)=>{if(!ok)throw Error(step)}
 check(/^hc-[a-z0-9]{8,24}$/.test(ref),'run ID')
 const email=ref+'@example.invalid', label=ref+' updated'
 const user=(action,args)=>call('platform_user',{action,...args})
 const org=(action,args)=>call('platform_organization',{action,tenantRef:ref,...args})
 let id,owned=false,joined=false
 const cleanup=[]
 try{
 const u=await user('create',{email,displayName:ref})
 check(u.email===email&&u.id&&u.displayName===ref,'create account')
 id=u.id
 check(u.emailConfirmed===false,'unverified account')
 const o=await org('create',{displayName:ref})
 check(o.tenantRef===ref,'create organization')
 owned=true
 await Promise.all([user('update',{userId:id,displayName:label}),org('rename',{displayName:label})])
 const [a,b]=await Promise.all([user('get',{userId:id}),org('get')])
 check(a.id===id&&a.displayName===label&&b.tenantRef===ref&&b.displayName===label,'read changes')
 const m=await org('add_member',{userId:id,role:'member'})
 check(m.userId===id&&m.tenantRef===ref,'add member')
 joined=true
 const changed=await org('set_member_role',{userId:id,role:'billing'})
 check(changed.role==='billing'&&changed.userId===id,'change role')
 const list=await org('members')
 check(list.members.some(x=>x.userId===id&&x.role==='billing'),'verify role')
 }finally{
 const attempt=async(step,op)=>{try{if(!await op())cleanup.push(step)}catch{cleanup.push(step)}}
 if(joined)await attempt('remove member',async()=>{const m=await org('remove_member',{userId:id});return m.status==='suspended'&&m.userId===id&&m.tenantRef===ref})
 if(owned)await attempt('archive organization',async()=>{const o=await org('archive');return o.status==='suspended'&&o.tenantRef===ref})
 if(id)await attempt('soft delete account',async()=>{const u=await user('delete',{userId:id});return u.deleted===true&&u.id===id})
 check(!cleanup.length,'cleanup: '+cleanup.join(','))
 }
 return {account:true,organization:true,membership:true}
}
