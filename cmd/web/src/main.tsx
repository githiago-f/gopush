import React, { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider, useMutation } from '@tanstack/react-query'
import { createRootRoute, createRoute, createRouter, Outlet, RouterProvider } from '@tanstack/react-router'
import './style.css'
import './topics.css'

type Identity = { privateKey: string; publicKey: string; deviceId: string; deviceIds?: Record<string,string>; topics: Record<string,string>; lastEvents?: Record<string,number> }
type Notification = { id:string; topic_id:string; sender_device_id:string; ciphertext:string; created_at:string; sequence:number; plaintext?:string }
const stateKey='gopush.identity.v1'
let apiBase=location.origin
const enc=new TextEncoder(), dec=new TextDecoder()
const b64=(b:ArrayBuffer|Uint8Array)=>btoa(String.fromCharCode(...new Uint8Array(b instanceof Uint8Array?b:b)))
const unb64=(s:string)=>Uint8Array.from(atob(s),c=>c.charCodeAt(0))
function getIdentity():Identity|null { try{return JSON.parse(localStorage.getItem(stateKey)||'null')}catch{return null} }
function saveIdentity(i:Identity){localStorage.setItem(stateKey,JSON.stringify(i))}
async function newIdentity():Promise<Identity>{const kp=await crypto.subtle.generateKey({name:'Ed25519'},true,['sign','verify']);return {privateKey:b64(await crypto.subtle.exportKey('pkcs8',kp.privateKey)),publicKey:b64(await crypto.subtle.exportKey('raw',kp.publicKey)),deviceId:'',deviceIds:{},topics:{}}}
async function call<T>(path:string,method:string,body:unknown,identity:Identity,deviceId=identity.deviceId):Promise<T>{
 const data=body===undefined?'':JSON.stringify(body), ts=String(Math.floor(Date.now()/1000)), nonce=b64(crypto.getRandomValues(new Uint8Array(18))).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
 const privateKey=await crypto.subtle.importKey('pkcs8',unb64(identity.privateKey),{name:'Ed25519'},false,['sign'])
 const message=enc.encode([method,`/api${path}`,ts,nonce,data].join('\n'))
 const signature=b64(await crypto.subtle.sign({name:'Ed25519'},privateKey,message))
 const response=await fetch(`${apiBase.replace(/\/$/,'')}/api${path}`,{method,headers:{'Content-Type':'application/json','X-Signature':signature,'X-Signature-Timestamp':ts,'X-Signature-Nonce':nonce,'X-Device-ID':deviceId},body:data||undefined})
 const result=await response.json().catch(()=>({})); if(!response.ok)throw new Error(result.errors||response.statusText);return result as T
}
async function openEvents(topic:string,identity:Identity,after:number,signal:AbortSignal){
 const path=`/topics/${encodeURIComponent(topic)}/events`,ts=String(Math.floor(Date.now()/1000)),nonce=b64(crypto.getRandomValues(new Uint8Array(18))).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
 const privateKey=await crypto.subtle.importKey('pkcs8',unb64(identity.privateKey),{name:'Ed25519'},false,['sign'])
 const signature=b64(await crypto.subtle.sign({name:'Ed25519'},privateKey,enc.encode(['GET',`/api${path}`,ts,nonce,''].join('\n'))))
 return fetch(`${apiBase.replace(/\/$/,'')}/api${path}`,{method:'GET',signal,headers:{'X-Signature':signature,'X-Signature-Timestamp':ts,'X-Signature-Nonce':nonce,'X-Device-ID':identity.deviceIds?.[topic]||identity.deviceId,...(after>0?{'Last-Event-ID':String(after)}:{})}})
}
async function encrypt(keyText:string,text:string){const key=await crypto.subtle.importKey('raw',unb64(keyText),{name:'AES-GCM'},false,['encrypt']);const nonce=crypto.getRandomValues(new Uint8Array(12));const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce},key,enc.encode(text));const bytes=new Uint8Array(nonce.length+cipher.byteLength);bytes.set(nonce);bytes.set(new Uint8Array(cipher),nonce.length);return b64(bytes.buffer).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')}
async function decrypt(keyText:string,text:string){const bytes=unb64(text.replaceAll('-','+').replaceAll('_','/'));const key=await crypto.subtle.importKey('raw',unb64(keyText),{name:'AES-GCM'},false,['decrypt']);const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.slice(0,12)},key,bytes.slice(12));return dec.decode(plain)}
function App(){
 const [identity,setIdentity]=useState<Identity|null>(getIdentity),[server,setServer]=useState(location.origin),[topic,setTopic]=useState(''),[inviteCode,setInviteCode]=useState(''),[groupKey,setGroupKey]=useState(''),[invite,setInvite]=useState(''),[message,setMessage]=useState(''),[notice,setNotice]=useState('')
 const activeKey=identity?.topics[topic]||''
 const [notifications,setNotifications]=useState<Notification[]>([])
 useEffect(()=>{
  if(!identity||!topic||!activeKey)return
  const controller=new AbortController();let stopped=false
  setNotifications([])
  const connect=async()=>{while(!stopped){try{
   const stored=getIdentity();let cursor=stored?.lastEvents?.[topic]||0
   const response=await openEvents(topic,identity,cursor,controller.signal)
   if(!response.ok||!response.body)throw Error((await response.text())||`SSE request failed (${response.status})`)
   const reader=response.body.getReader(),decoder=new TextDecoder();let buffer=''
   while(!stopped){const {value,done}=await reader.read();if(done)break;buffer+=decoder.decode(value,{stream:true}).replaceAll('\r\n','\n')
    let boundary;while((boundary=buffer.indexOf('\n\n'))>=0){const block=buffer.slice(0,boundary);buffer=buffer.slice(boundary+2);if(!block||block.startsWith(':'))continue
     let event='message',eventID='',data='';for(const line of block.split('\n')){if(line.startsWith('event:'))event=line.slice(6).trim();else if(line.startsWith('id:'))eventID=line.slice(3).trim();else if(line.startsWith('data:'))data+=line.slice(5).trim()}
     if(event==='revoked'){setNotice('This device was revoked from the topic');stopped=true;break}
     if(event!=='notification'||!data)continue
     const item=JSON.parse(data) as Omit<Notification,'sequence'|'plaintext'>;const sequence=Number(eventID);if(!Number.isSafeInteger(sequence)||sequence<=cursor)continue
     const plaintext=await decrypt(activeKey,item.ciphertext).catch(()=> '[cannot decrypt]');setNotifications(previous=>[...previous,{...item,sequence,plaintext}]);cursor=sequence
     const latest=getIdentity();if(latest){latest.lastEvents={...latest.lastEvents,[topic]:cursor};saveIdentity(latest)}
    }
   }
  }catch(error){if(controller.signal.aborted||stopped)break;setNotice(`SSE reconnecting: ${String(error)}`)}
   if(!stopped)await new Promise(resolve=>setTimeout(resolve,1500))
  }}
  void connect();return()=>{stopped=true;controller.abort()}
 },[identity?.privateKey,identity?.deviceIds?.[topic],identity?.deviceId,topic,activeKey,server])
 const doCreate=useMutation({mutationFn:async()=>{const i=identity||await newIdentity();const group=b64(crypto.getRandomValues(new Uint8Array(32)));const t=await call<{id:string;device_id:string}>('/topics','POST',{id:topic,owner_public_key:i.publicKey},i,'');i.deviceId=t.device_id;i.deviceIds={...i.deviceIds,[t.id]:t.device_id};i.topics={...i.topics,[t.id]:group};saveIdentity(i);setIdentity(i);setTopic(t.id);setGroupKey(group);setNotice(`Topic created: ${t.id}`)},onError:e=>setNotice(String(e))})
 const doInvite=useMutation({mutationFn:async()=>{if(!identity)throw Error('Create or join a topic first');const r=await call<{access_code:string;expires_at:string}>(`/topics/${encodeURIComponent(topic)}/invites`,'POST',undefined,identity,identity.deviceIds?.[topic]||identity.deviceId);setInvite(JSON.stringify({topic_id:topic,access_code:r.access_code,group_key:activeKey}));setNotice(`Invite expires ${new Date(r.expires_at).toLocaleString()}`)},onError:e=>setNotice(String(e))})
 const doJoin=useMutation({mutationFn:async()=>{const i=identity||await newIdentity();const r=await fetch(`${apiBase.replace(/\/$/,'')}/api/topics/${encodeURIComponent(topic)}/devices`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({access_code:inviteCode,public_key:i.publicKey})});const d=await r.json();if(!r.ok)throw Error(d.errors||r.statusText);i.deviceId=d.id;i.deviceIds={...i.deviceIds,[topic]:d.id};i.topics={...i.topics,[topic]:groupKey};saveIdentity(i);setIdentity(i);setNotice('Device joined topic')},onError:e=>setNotice(String(e))})
 const doSend=useMutation({mutationFn:async()=>{if(!identity)throw Error('Set up a device first');const ciphertext=await encrypt(activeKey,message);await call(`/topics/${encodeURIComponent(topic)}/notifications`,'POST',{ciphertext},identity,identity.deviceIds?.[topic]||identity.deviceId);setMessage('')},onError:e=>setNotice(String(e))})
 return <main><header><div className="brand"><span className="mark">G</span><div><b>gopush</b><small>private notification channels</small></div></div><label className="server">SERVER<input value={server} onChange={e=>{setServer(e.target.value);apiBase=e.target.value}} placeholder="http://localhost:8080"/></label><button className="quiet" onClick={()=>{localStorage.removeItem(stateKey);setIdentity(null);setNotice('Local identity cleared')}}>Reset device</button></header>
 <section className="hero"><span className="eyebrow">END-TO-END ENCRYPTED</span><h1>Your messages stay yours.</h1><p>Create a private topic, invite a device, and exchange notifications. Encryption keys stay in this browser.</p></section>
 <section className="layout"><aside className="card"><div className="section-title"><div><span className="eyebrow">01 / TOPIC</span><h2>Connect a device</h2></div><span className="status">{identity?'DEVICE READY':'NO DEVICE'}</span></div><label>Topic ID<input value={topic} onChange={e=>setTopic(e.target.value)} placeholder="team-alerts"/></label><button className="primary" disabled={!topic||doCreate.isPending} onClick={()=>doCreate.mutate()}>Create topic</button><div className="divider"><span>OR JOIN WITH AN INVITE</span></div><label>Invite code<input value={inviteCode} onChange={e=>setInviteCode(e.target.value)} placeholder="Paste one-time code"/></label><label>Topic key<input value={groupKey} onChange={e=>setGroupKey(e.target.value)} placeholder="Share separately with inviter"/></label><button className="secondary" disabled={!topic||!inviteCode||!groupKey||doJoin.isPending} onClick={()=>doJoin.mutate()}>Join topic</button>{identity&&<div className="device">Device <code>{identity.deviceIds?.[topic]||identity.deviceId||'New device'}</code>{Object.keys(identity.topics).length>0&&<div className="topic-list"><span>YOUR TOPICS</span>{Object.keys(identity.topics).map(id=><button key={id} className={topic===id?'selected':''} onClick={()=>setTopic(id)}>{id}<span>↗</span></button>)}</div>}</div>}</aside>
 <section className="card conversation"><div className="section-title"><div><span className="eyebrow">02 / TOPIC NOTIFICATIONS</span><h2>{topic||'Choose a topic'}</h2></div><button className="secondary compact" disabled={!identity||!activeKey||doInvite.isPending} onClick={()=>doInvite.mutate()}>Create invite</button></div><div className="thread">{!topic&&<p className="empty">Create or join a topic to view its notifications.</p>}{notifications.map(n=><article className="bubble" key={n.sequence}><p>{n.plaintext}</p><time>{new Date(n.created_at).toLocaleString()}</time></article>)}</div><div className="composer"><input value={message} onChange={e=>setMessage(e.target.value)} onKeyDown={e=>{if(e.key==='Enter'&&message)doSend.mutate()}} placeholder="Write a topic notification…"/><button className="primary" disabled={!message||!activeKey||doSend.isPending} onClick={()=>doSend.mutate()}>Publish ↗</button></div></section></section>
 {(invite||notice)&&<section className="notice"><div><strong>{notice||'Share this invite and topic key securely'}</strong>{invite&&<textarea readOnly value={invite} onFocus={e=>e.currentTarget.select()}/>}</div>{invite&&<button className="secondary" onClick={()=>navigator.clipboard.writeText(invite)}>Copy invite</button>}</section>}
 <footer><span>Messages are encrypted before leaving this device.</span><span>{identity?'Ed25519 signatures · AES-256-GCM':'Keys generated locally'}</span></footer></main>
}
const queryClient=new QueryClient()
const rootRoute=createRootRoute({component:()=> <QueryClientProvider client={queryClient}><Outlet/></QueryClientProvider>})
const indexRoute=createRoute({getParentRoute:()=>rootRoute,path:'/',component:App})
const routeTree=rootRoute.addChildren([indexRoute]);const router=createRouter({routeTree})
declare module '@tanstack/react-router' { interface Register { router:typeof router } }
createRoot(document.getElementById('root')!).render(<React.StrictMode><RouterProvider router={router}/></React.StrictMode>)
