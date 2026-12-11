import React, { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider, useMutation } from '@tanstack/react-query'
import { createRootRoute, createRoute, createRouter, Outlet, RouterProvider } from '@tanstack/react-router'
import './style.css'
import './topics.css'

type Identity = { privateKey: string; publicKey: string; deviceId: string; deviceIds?: Record<string,string>; topics: Record<string,string>; lastEvents?: Record<string,number> }
type Notification = { id:string; topic_id:string; sender_device_id:string; ciphertext:string; created_at:string; sequence:number; plaintext?:string }
type Invite = { topic_id:string; access_code:string; group_key:string }
const stateKey='gopush.identity.v1'
// the web client is served by the relay itself: same origin, no CORS
const apiBase=location.origin
const enc=new TextEncoder(), dec=new TextDecoder()
const b64=(b:ArrayBuffer|Uint8Array)=>btoa(String.fromCharCode(...new Uint8Array(b instanceof Uint8Array?b:b)))
const b64url=(b:ArrayBuffer|Uint8Array)=>b64(b).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
const unb64=(s:string)=>{s=s.trim().replaceAll('-','+').replaceAll('_','/');while(s.length%4)s+='=';return Uint8Array.from(atob(s),c=>c.charCodeAt(0))}
const deviceFor=(i:Identity,topic:string)=>i.deviceIds?.[topic]||i.deviceId
const errText=(e:unknown)=>String(e instanceof Error?e.message:e)

// ---------------------------------------------------------------- local state
function getIdentity():Identity|null { try{return JSON.parse(localStorage.getItem(stateKey)||'null')}catch{return null} }
function saveIdentity(i:Identity){localStorage.setItem(stateKey,JSON.stringify(i));void syncTopicKeys(i.topics).catch(()=>{})}
async function newIdentity():Promise<Identity>{const kp=await crypto.subtle.generateKey({name:'Ed25519'},true,['sign','verify']) as CryptoKeyPair;return {privateKey:b64(await crypto.subtle.exportKey('pkcs8',kp.privateKey)),publicKey:b64(await crypto.subtle.exportKey('raw',kp.publicKey)),deviceId:'',deviceIds:{},topics:{}}}

// Topic keys are mirrored to IndexedDB: the service worker cannot read localStorage and
// needs them to decrypt pushes. Private signing keys stay in the page only.
function openKeyDB():Promise<IDBDatabase>{return new Promise((resolve,reject)=>{const r=indexedDB.open('gopush',1);r.onupgradeneeded=()=>r.result.createObjectStore('topic-keys');r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error)})}
async function syncTopicKeys(topics:Record<string,string>|null){
 const db=await openKeyDB()
 try{await new Promise<void>((resolve,reject)=>{const tx=db.transaction('topic-keys','readwrite');const store=tx.objectStore('topic-keys');store.clear();for(const [topic,key] of Object.entries(topics||{}))store.put(key,topic);tx.oncomplete=()=>resolve();tx.onerror=()=>reject(tx.error)})}
 finally{db.close()}
}

// Received notifications are kept in IndexedDB (ciphertext only, decrypted for display)
// until the user deletes them; the SSE cursor keeps deleted ones from coming back.
type StoredMessage = Omit<Notification,'plaintext'>
function openMsgDB():Promise<IDBDatabase>{return new Promise((resolve,reject)=>{const r=indexedDB.open('gopush-messages',1);r.onupgradeneeded=()=>{const st=r.result.createObjectStore('messages',{keyPath:['topic_id','sequence']});st.createIndex('topic','topic_id')};r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error)})}
async function msgTx<T>(mode:IDBTransactionMode,run:(st:IDBObjectStore)=>IDBRequest<T>|void):Promise<T|undefined>{const db=await openMsgDB();try{return await new Promise<T|undefined>((resolve,reject)=>{const tx=db.transaction('messages',mode);const req=run(tx.objectStore('messages'));let out:T|undefined;if(req)req.onsuccess=()=>{out=req.result};tx.oncomplete=()=>resolve(out);tx.onerror=()=>reject(tx.error)})}finally{db.close()}}
const saveMessage=(m:StoredMessage)=>msgTx('readwrite',st=>{st.put(m)})
const loadMessages=async(topic:string)=>((await msgTx<StoredMessage[]>('readonly',st=>st.index('topic').getAll(topic)))||[]).sort((a,b)=>a.sequence-b.sequence)
const deleteMessage=(topic:string,sequence:number)=>msgTx('readwrite',st=>{st.delete([topic,sequence])})
const clearMessages=(topic:string|null)=>msgTx('readwrite',st=>{if(topic===null){st.clear();return}const r=st.index('topic').openKeyCursor(IDBKeyRange.only(topic));r.onsuccess=()=>{const c=r.result;if(c){st.delete(c.primaryKey);c.continue()}}})

// ---------------------------------------------------------------- API
async function signedHeaders(method:string,path:string,data:string,identity:Identity,deviceId:string){
 const ts=String(Math.floor(Date.now()/1000)), nonce=b64url(crypto.getRandomValues(new Uint8Array(18)))
 const privateKey=await crypto.subtle.importKey('pkcs8',unb64(identity.privateKey),{name:'Ed25519'},false,['sign'])
 const signature=b64(await crypto.subtle.sign({name:'Ed25519'},privateKey,enc.encode([method,`/api${path}`,ts,nonce,data].join('\n'))))
 return {'X-Signature':signature,'X-Signature-Timestamp':ts,'X-Signature-Nonce':nonce,'X-Device-ID':deviceId}
}
async function call<T>(path:string,method:string,body:unknown,identity:Identity,deviceId=identity.deviceId):Promise<T>{
 const data=body===undefined?'':JSON.stringify(body)
 const response=await fetch(`${apiBase}/api${path}`,{method,headers:{'Content-Type':'application/json',...await signedHeaders(method,path,data,identity,deviceId)},body:data||undefined})
 if(response.status===204)return {} as T
 const result=await response.json().catch(()=>({})); if(!response.ok)throw new Error(result.errors||response.statusText);return result as T
}
async function openEvents(topic:string,identity:Identity,after:number,signal:AbortSignal){
 const path=`/topics/${encodeURIComponent(topic)}/events`
 return fetch(`${apiBase}/api${path}`,{method:'GET',signal,headers:{...await signedHeaders('GET',path,'',identity,deviceFor(identity,topic)),...(after>0?{'Last-Event-ID':String(after)}:{})}})
}
async function encrypt(keyText:string,text:string){const key=await crypto.subtle.importKey('raw',unb64(keyText),{name:'AES-GCM'},false,['encrypt']);const nonce=crypto.getRandomValues(new Uint8Array(12));const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce},key,enc.encode(text));const bytes=new Uint8Array(nonce.length+cipher.byteLength);bytes.set(nonce);bytes.set(new Uint8Array(cipher),nonce.length);return b64url(bytes)}
async function decrypt(keyText:string,text:string){const bytes=unb64(text);const key=await crypto.subtle.importKey('raw',unb64(keyText),{name:'AES-GCM'},false,['decrypt']);const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.slice(0,12)},key,bytes.slice(12));return dec.decode(plain)}
function parseMessage(text:string):{title:string;body:string}{try{const m=JSON.parse(text);if(m&&typeof m==='object'&&typeof m.body==='string')return {title:typeof m.title==='string'?m.title:'',body:m.body}}catch{}return {title:'',body:text}}

// An invite is a link with {topic_id, access_code, group_key} base64url-encoded in #join=
// (the fragment never reaches the server), or that JSON itself.
function parseInvite(text:string):Invite|null{
 try{
  let raw=text.trim()
  const i=raw.indexOf('#join=');if(i>=0)raw=dec.decode(unb64(raw.slice(i+6)))
  const v=JSON.parse(raw);if(typeof v.topic_id==='string'&&typeof v.access_code==='string'&&typeof v.group_key==='string')return v
 }catch{}
 return null
}

// ---------------------------------------------------------------- Web Push
const isIOS=/iPad|iPhone|iPod/.test(navigator.userAgent)||(navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1)
const standalone=matchMedia('(display-mode: standalone)').matches||(navigator as unknown as {standalone?:boolean}).standalone===true
const pushSupported='serviceWorker' in navigator&&'PushManager' in window&&'Notification' in window
const swReady:Promise<ServiceWorkerRegistration>=('serviceWorker' in navigator)?navigator.serviceWorker.register('/sw.js',{scope:'/'}).then(()=>navigator.serviceWorker.ready):Promise.reject(new Error('Service workers are not available'))
// The service worker (install as an app, notifications) only registers when the device
// trusts the server's certificate; remember why it failed to tell the user.
let swFailure=''
swReady.catch(e=>{swFailure=errText(e)})
// Ask the browser to keep this site's data (keys, topics) instead of evicting it when space runs low.
const persistStorage=()=>{void navigator.storage?.persist?.().catch(()=>false)}
persistStorage()

function sameKey(a:ArrayBuffer|null|undefined,b:Uint8Array){if(!a)return false;const x=new Uint8Array(a);return x.length===b.length&&x.every((v,i)=>v===b[i])}
async function vapidKey():Promise<Uint8Array>{const r=await fetch(`${apiBase}/api/push/vapid-public-key`);const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.errors||'Web Push is not configured on the server');return unb64(d.public_key)}
// Subscribes this browser (once) and registers the subscription for every topic device.
async function enablePush(identity:Identity,ask:boolean):Promise<string>{
 if(!pushSupported)throw Error(isIOS&&!standalone?'On iPhone: Share → Add to Home Screen, then open gopush from its icon':'This browser does not support Web Push')
 if(ask&&Notification.permission!=='granted'&&await Notification.requestPermission()!=='granted')throw Error('Notifications were not allowed')
 if(Notification.permission!=='granted')return ''
 const reg=await swReady, key=await vapidKey()
 let sub=await reg.pushManager.getSubscription()
 if(sub&&!sameKey(sub.options.applicationServerKey,key)){await sub.unsubscribe();sub=null}
 if(!sub)sub=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:key as BufferSource})
 const json=sub.toJSON(), body={endpoint:json.endpoint,keys:{p256dh:json.keys?.p256dh,auth:json.keys?.auth}}
 await syncTopicKeys(identity.topics)
 const topics=Object.keys(identity.topics), failed:string[]=[]
 for(const topic of topics){try{await call(`/topics/${encodeURIComponent(topic)}/push-subscriptions`,'POST',body,identity,deviceFor(identity,topic))}catch(e){failed.push(`${topic}: ${errText(e)}`)}}
 if(failed.length)throw Error(`Push not enabled for ${failed.join('; ')}`)
 return topics.length?`Notifications on for ${topics.join(', ')}`:'Notifications allowed; join a topic to receive them'
}
async function disablePush(identity:Identity|null){
 const reg=await swReady, sub=await reg.pushManager.getSubscription(); if(!sub)return
 if(identity)for(const topic of Object.keys(identity.topics)){try{await call(`/topics/${encodeURIComponent(topic)}/push-subscriptions`,'DELETE',{endpoint:sub.endpoint},identity,deviceFor(identity,topic))}catch{}}
 await sub.unsubscribe()
}

// ---------------------------------------------------------------- UI
function pendingInvite():Invite|null{
 if(!location.hash.startsWith('#join='))return null
 const invite=parseInvite(location.hash)
 history.replaceState(null,'',location.pathname+location.search) // keep the key out of history
 return invite
}
const startInvite=pendingInvite()
const startTopic=new URLSearchParams(location.search).get('topic')||''

function App(){
 const [identity,setIdentity]=useState<Identity|null>(getIdentity)
 const [topic,setTopic]=useState(startInvite?.topic_id||startTopic||Object.keys(getIdentity()?.topics||{})[0]||'')
 const [inviteCode,setInviteCode]=useState(startInvite?.access_code||''),[groupKey,setGroupKey]=useState(startInvite?.group_key||'')
 const [invite,setInvite]=useState(''),[message,setMessage]=useState(''),[notice,setNotice]=useState(startInvite?'Invite loaded: press Join topic':'')
 const [pushState,setPushState]=useState<string>(()=>!pushSupported?'unsupported':Notification.permission)
 const [certProblem,setCertProblem]=useState(false)
 useEffect(()=>{swReady.then(()=>setCertProblem(false)).catch(()=>setCertProblem(/ssl|certificate|security|secure/i.test(swFailure)||!window.isSecureContext))},[])
 const activeKey=identity?.topics[topic]||''
 const topicList=Object.keys(identity?.topics||{}).join(',')
 const [notifications,setNotifications]=useState<Notification[]>([])
 const fail=(e:unknown)=>setNotice(errText(e))
 // keep the server's subscriptions and the worker's keys current on every visit
 useEffect(()=>{if(identity&&pushSupported&&Notification.permission==='granted')enablePush(identity,false).then(()=>setPushState('granted')).catch(fail)},[identity?.privateKey,topicList])
 useEffect(()=>{
  if(!identity||!topic||!activeKey)return
  const controller=new AbortController();let stopped=false
  setNotifications([])
  const connect=async()=>{
   const kept=await loadMessages(topic).catch(()=>[] as StoredMessage[])
   const shown=await Promise.all(kept.map(async m=>({...m,plaintext:await decrypt(activeKey,m.ciphertext).catch(()=>'[cannot decrypt]')})))
   if(!stopped)setNotifications(shown)
   while(!stopped){try{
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
     await saveMessage({...item,sequence}).catch(()=>{})
     const plaintext=await decrypt(activeKey,item.ciphertext).catch(()=> '[cannot decrypt]');setNotifications(previous=>previous.some(p=>p.sequence===sequence)?previous:[...previous,{...item,sequence,plaintext}]);cursor=sequence
     const latest=getIdentity();if(latest){latest.lastEvents={...latest.lastEvents,[topic]:cursor};saveIdentity(latest)}
    }
   }
  }catch(error){if(controller.signal.aborted||stopped)break;setNotice(`SSE reconnecting: ${errText(error)}`)}
   if(!stopped)await new Promise(resolve=>setTimeout(resolve,1500))
  }}
  void connect();return()=>{stopped=true;controller.abort()}
 },[identity?.privateKey,identity?.deviceIds?.[topic],identity?.deviceId,topic,activeKey])
 const doCreate=useMutation({mutationFn:async()=>{const i=identity||await newIdentity();const group=b64(crypto.getRandomValues(new Uint8Array(32)));const t=await call<{id:string;device_id:string}>('/topics','POST',{id:topic,owner_public_key:i.publicKey},i,'');i.deviceId=t.device_id;i.deviceIds={...i.deviceIds,[t.id]:t.device_id};i.topics={...i.topics,[t.id]:group};saveIdentity(i);persistStorage();setIdentity({...i});setTopic(t.id);setNotice(`Topic created: ${t.id}`)},onError:fail})
 const doInvite=useMutation({mutationFn:async()=>{if(!identity)throw Error('Create or join a topic first');const r=await call<{access_code:string;expires_at:string}>(`/topics/${encodeURIComponent(topic)}/invites`,'POST',undefined,identity,deviceFor(identity,topic));const inv:Invite={topic_id:topic,access_code:r.access_code,group_key:activeKey};setInvite(`${location.origin}/#join=${b64url(enc.encode(JSON.stringify(inv)))}`);setNotice(`Invite link, single use, expires ${new Date(r.expires_at).toLocaleString()}. It contains the topic key: send it only over a channel you trust.`)},onError:fail})
 const doJoin=useMutation({mutationFn:async()=>{if(unb64(groupKey).length!==32)throw Error('The topic key must be 32 bytes');const i=identity||await newIdentity();const r=await fetch(`${apiBase}/api/topics/${encodeURIComponent(topic)}/devices`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({access_code:inviteCode,public_key:i.publicKey})});const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.errors||r.statusText);i.deviceId=d.id;i.deviceIds={...i.deviceIds,[topic]:d.id};i.topics={...i.topics,[topic]:groupKey};saveIdentity(i);persistStorage();setIdentity({...i});setInviteCode('');setGroupKey('');setNotice(pushState==='granted'?'Device joined topic':'Device joined topic. Turn on notifications above to get them on this device.')},onError:fail})
 const doSend=useMutation({mutationFn:async()=>{if(!identity)throw Error('Set up a device first');const ciphertext=await encrypt(activeKey,message);await call(`/topics/${encodeURIComponent(topic)}/notifications`,'POST',{ciphertext},identity,deviceFor(identity,topic));setMessage('')},onError:fail})
 const doPush=useMutation({mutationFn:async()=>{if(!identity)throw Error('Join a topic first');setNotice(await enablePush(identity,true));setPushState(Notification.permission)},onError:e=>{fail(e);if(pushSupported)setPushState(Notification.permission)}})
 const doUnpush=useMutation({mutationFn:async()=>{await disablePush(identity);setPushState('default');setNotice('Notifications off on this device')},onError:fail})
 const reset=async()=>{if(!confirm('Forget this device? Its keys are deleted from this browser and it leaves every topic.'))return;await disablePush(identity).catch(()=>{});localStorage.removeItem(stateKey);await syncTopicKeys(null).catch(()=>{});await clearMessages(null).catch(()=>{});setNotifications([]);setIdentity(null);setNotice('Local identity cleared')}
 const pushText=pushState==='unsupported'?(isIOS&&!standalone?'On iPhone, add gopush to the Home Screen (Share → Add to Home Screen) and open it from there.':'This browser cannot receive push notifications.'):pushState==='denied'?'Notifications are blocked for this site: allow them in the browser or app settings.':pushState==='granted'?'This device gets a notification for every new message in your topics, even with the app closed.':'Get a notification for every new message, even with the app closed.'
 const hasTopics=!!identity&&Object.keys(identity.topics).length>0
 return <main><header><div className="brand"><span className="mark">G</span><div><b>gopush</b><small>private notification channels</small></div></div><button className="quiet" onClick={()=>void reset()}>Reset device</button></header>
 {certProblem&&<section className="card warn"><span className="eyebrow">THIS DEVICE DOES NOT TRUST THE SERVER</span><h2>Install the lab certificate first</h2><p className="muted">Without it the browser will not install gopush as an app or turn on notifications. Download <a href={`http://${location.hostname}/lab-push-ca.crt`}>the lab certificate</a> and install it as a CA certificate (Android: Settings › Security › Install from storage › CA certificate; Windows without admin: <code>certutil -user -addstore Root lab-push-ca.crt</code>), check its SHA-256 fingerprint, then reopen this page.</p></section>}
 <section className="hero"><span className="eyebrow">END-TO-END ENCRYPTED</span><h1>Your messages stay yours.</h1><p>Create a private topic, invite a device, and exchange notifications. Encryption keys stay on this device.</p></section>
 <section className="card push"><div className="section-title"><div><span className="eyebrow">NOTIFICATIONS</span><h2>This device</h2></div><span className="status">{pushState==='granted'?'ON':pushState==='denied'?'BLOCKED':pushState==='unsupported'?'UNAVAILABLE':'OFF'}</span></div><p className="muted">{pushText}{!hasTopics&&pushState!=='unsupported'?' Join a topic first.':''}</p>{pushSupported&&pushState!=='denied'&&(pushState==='granted'?<button className="secondary" disabled={doUnpush.isPending} onClick={()=>doUnpush.mutate()}>Turn off</button>:<button className="primary" disabled={!hasTopics||doPush.isPending} onClick={()=>doPush.mutate()}>Turn on notifications</button>)}</section>
 <section className="layout"><aside className="card"><div className="section-title"><div><span className="eyebrow">01 / TOPIC</span><h2>Connect a device</h2></div><span className="status">{identity?'DEVICE READY':'NO DEVICE'}</span></div>
 <label>Paste an invite link<input onChange={e=>{const inv=parseInvite(e.target.value);if(inv){setTopic(inv.topic_id);setInviteCode(inv.access_code);setGroupKey(inv.group_key);setNotice('Invite loaded: press Join topic');e.target.value=''}}} placeholder="https://…/#join=…"/></label>
 <label>Topic ID<input value={topic} onChange={e=>setTopic(e.target.value)} placeholder="team-alerts"/></label><label>Invite code<input value={inviteCode} onChange={e=>setInviteCode(e.target.value)} placeholder="One-time code"/></label><label>Topic key<input value={groupKey} onChange={e=>setGroupKey(e.target.value)} placeholder="Shared by the inviter"/></label><button className="primary" disabled={!topic||!inviteCode||!groupKey||doJoin.isPending} onClick={()=>doJoin.mutate()}>Join topic</button>
 <div className="divider"><span>OR START A NEW TOPIC</span></div><button className="secondary" disabled={!topic||doCreate.isPending||!!identity?.topics[topic]} onClick={()=>doCreate.mutate()}>Create topic “{topic||'…'}”</button>
 {identity&&<div className="device">Device <code>{deviceFor(identity,topic)||'New device'}</code>{hasTopics&&<div className="topic-list"><span>YOUR TOPICS</span>{Object.keys(identity.topics).map(id=><button key={id} className={topic===id?'selected':''} onClick={()=>setTopic(id)}>{id}<span>↗</span></button>)}</div>}</div>}</aside>
 <section className="card conversation"><div className="section-title"><div><span className="eyebrow">02 / TOPIC NOTIFICATIONS</span><h2>{topic||'Choose a topic'}</h2></div><div className="row"><button className="quiet compact" disabled={!activeKey||notifications.length===0} onClick={()=>{if(confirm(`Delete all ${notifications.length} kept messages of “${topic}” from this device?`))void clearMessages(topic).then(()=>setNotifications([]))}}>Clear</button><button className="secondary compact" disabled={!identity||!activeKey||doInvite.isPending} onClick={()=>doInvite.mutate()}>Invite a device</button></div></div><div className="thread">{!activeKey&&<p className="empty">Join or create a topic to view its notifications.</p>}{activeKey&&notifications.length===0&&<p className="empty">No messages kept on this device. New ones appear here and stay until you delete them and, with notifications on, on your lock screen.</p>}{notifications.map(n=>{const m=parseMessage(n.plaintext||'');return <article className="bubble" key={n.sequence}><button className="del" title="Delete from this device" aria-label="Delete message" onClick={()=>void deleteMessage(topic,n.sequence).then(()=>setNotifications(p=>p.filter(x=>x.sequence!==n.sequence)))}>×</button>{m.title&&<strong>{m.title}</strong>}<p>{m.body}</p><time>{new Date(n.created_at).toLocaleString()}</time></article>})}</div><div className="composer"><input value={message} onChange={e=>setMessage(e.target.value)} onKeyDown={e=>{if(e.key==='Enter'&&message&&activeKey)doSend.mutate()}} placeholder="Write a topic notification…"/><button className="primary" disabled={!message||!activeKey||doSend.isPending} onClick={()=>doSend.mutate()}>Publish ↗</button></div></section></section>
 {(invite||notice)&&<section className="notice"><div><strong>{notice}</strong>{invite&&<textarea readOnly value={invite} onFocus={e=>e.currentTarget.select()}/>}</div><div className="row">{invite&&<button className="secondary" onClick={()=>void navigator.clipboard.writeText(invite)}>Copy link</button>}<button className="quiet" onClick={()=>{setNotice('');setInvite('')}}>Dismiss</button></div></section>}
 <footer><span>Messages are encrypted before leaving this device.</span><span>Ed25519 signatures · AES-256-GCM · Web Push</span></footer></main>
}
const queryClient=new QueryClient()
const rootRoute=createRootRoute({component:()=> <QueryClientProvider client={queryClient}><Outlet/></QueryClientProvider>})
const indexRoute=createRoute({getParentRoute:()=>rootRoute,path:'/',component:App})
const routeTree=rootRoute.addChildren([indexRoute]);const router=createRouter({routeTree})
declare module '@tanstack/react-router' { interface Register { router:typeof router } }
createRoot(document.getElementById('root')!).render(<React.StrictMode><RouterProvider router={router}/></React.StrictMode>)
