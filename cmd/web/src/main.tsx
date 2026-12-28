import React, { useEffect, useMemo, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider, useMutation } from '@tanstack/react-query'
import { createRootRoute, createRoute, createRouter, Outlet, RouterProvider } from '@tanstack/react-router'
import { Dialog, Icon } from './ui'
import './style.css'

type Identity = { privateKey: string; publicKey: string; deviceId: string; deviceIds?: Record<string,string>; topics: Record<string,string>; lastEvents?: Record<string,number> }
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
// pinned_at marks the ones the user pinned; it never leaves this device.
type StoredMessage = { id:string; topic_id:string; sender_device_id:string; ciphertext:string; created_at:string; sequence:number; pinned_at?:string }
function openMsgDB():Promise<IDBDatabase>{return new Promise((resolve,reject)=>{const r=indexedDB.open('gopush-messages',1);r.onupgradeneeded=()=>{const st=r.result.createObjectStore('messages',{keyPath:['topic_id','sequence']});st.createIndex('topic','topic_id')};r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error)})}
async function msgTx<T>(mode:IDBTransactionMode,run:(st:IDBObjectStore)=>IDBRequest<T>|void):Promise<T|undefined>{const db=await openMsgDB();try{return await new Promise<T|undefined>((resolve,reject)=>{const tx=db.transaction('messages',mode);const req=run(tx.objectStore('messages'));let out:T|undefined;if(req)req.onsuccess=()=>{out=req.result};tx.oncomplete=()=>resolve(out);tx.onerror=()=>reject(tx.error)})}finally{db.close()}}
// a message received again (SSE replay) keeps its pin
const saveMessage=(m:StoredMessage)=>msgTx('readwrite',st=>{const r=st.get([m.topic_id,m.sequence]);r.onsuccess=()=>{const old=r.result as StoredMessage|undefined;st.put(old?.id===m.id&&old.pinned_at?{...m,pinned_at:old.pinned_at}:m)}})
const setPinned=(topic:string,sequence:number,pinned:boolean)=>msgTx('readwrite',st=>{const r=st.get([topic,sequence]);r.onsuccess=()=>{const {pinned_at:_,...m}=(r.result||{}) as StoredMessage;if(r.result)st.put(pinned?{...m,pinned_at:new Date().toISOString()}:m)}})
// every message of the topics that have a pinned one: a pin keeps the whole thread
const loadPinnedTopics=async()=>{const all=(await msgTx<StoredMessage[]>('readonly',st=>st.getAll()))||[],topics=new Set(all.filter(m=>m.pinned_at).map(m=>m.topic_id));return all.filter(m=>topics.has(m.topic_id))}
const loadMessages=async(topic:string)=>((await msgTx<StoredMessage[]>('readonly',st=>st.index('topic').getAll(topic)))||[]).sort((a,b)=>a.sequence-b.sequence)
const deleteMessages=(messages:StoredMessage[])=>msgTx('readwrite',st=>{for(const m of messages)st.delete([m.topic_id,m.sequence])})
const clearMessages=()=>msgTx('readwrite',st=>{st.clear()})

// Unread notifications are counted in IndexedDB, shared with the service worker, which adds
// the ones pushed while the app is closed. Keyed by topic and sequence, so one seen by both
// counts once, and so does a thread however many updates it got; "read" holds the last
// sequence read in each topic. Keep in step with sw.js.
function openUnreadDB():Promise<IDBDatabase>{return new Promise((resolve,reject)=>{const r=indexedDB.open('gopush-unread',1);r.onupgradeneeded=()=>{r.result.createObjectStore('unread',{keyPath:['topic','seq']});r.result.createObjectStore('read')};r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error)})}
async function unreadTx<T>(mode:IDBTransactionMode,run:(unread:IDBObjectStore,read:IDBObjectStore)=>IDBRequest<T>|void):Promise<T|undefined>{const db=await openUnreadDB();try{return await new Promise<T|undefined>((resolve,reject)=>{const tx=db.transaction(['unread','read'],mode);const req=run(tx.objectStore('unread'),tx.objectStore('read'));tx.oncomplete=()=>resolve(req?req.result:undefined);tx.onerror=()=>reject(tx.error)})}finally{db.close()}}
const addUnread=(topic:string,seq:number,thread:string)=>unreadTx('readwrite',(unread,read)=>{const r=read.get(topic);r.onsuccess=()=>{if(seq>(r.result||0))unread.put({topic,seq,thread})}})
const markRead=(topic:string,upTo:number)=>unreadTx('readwrite',(unread,read)=>{const r=read.get(topic);r.onsuccess=()=>{read.put(Math.max(upTo,r.result||0),topic);unread.delete(IDBKeyRange.bound([topic,0],[topic,upTo]))}})
const clearUnread=()=>unreadTx('readwrite',(unread,read)=>{unread.clear();read.clear()})
async function unreadCounts(){
 const seen:Record<string,Set<string|number>>={}
 for(const u of (await unreadTx<{topic:string;seq:number;thread?:string}[]>('readonly',unread=>unread.getAll()))||[])(seen[u.topic]??=new Set()).add(u.thread||u.seq)
 return Object.fromEntries(Object.entries(seen).map(([topic,threads])=>[topic,threads.size]))
}
const unreadChannel='BroadcastChannel' in window?new BroadcastChannel('gopush-unread'):null // other tabs and the service worker
const countText=(n:number)=>n>99?'99+':String(n)
// The count goes on the installed app's icon, the tab title and the tab icon.
let iconCount=-1
function showCount(n:number){
 document.title=n?`(${countText(n)}) gopush`:'gopush · Secure notifications'
 if(n===iconCount)return
 iconCount=n
 if('setAppBadge' in navigator)void (n?navigator.setAppBadge(n):navigator.clearAppBadge()).catch(()=>{})
 const link=document.querySelector<HTMLLinkElement>('link[rel=icon]');if(!link)return
 if(!n){link.type='image/svg+xml';link.href='/icons/icon.svg';return}
 const image=new Image()
 image.onload=()=>{
  const canvas=document.createElement('canvas');canvas.width=canvas.height=64
  const c=canvas.getContext('2d');if(!c||iconCount!==n)return
  c.drawImage(image,0,0,64,64);c.fillStyle='#e5383b';c.beginPath();c.arc(42,42,22,0,7);c.fill()
  c.fillStyle='#fff';c.font=`bold ${n>9?26:34}px system-ui, sans-serif`;c.textAlign='center';c.textBaseline='middle';c.fillText(n>99?'99':String(n),42,44)
  link.type='image/png';link.href=canvas.toDataURL('image/png')
 }
 image.src='/icons/icon-192.png'
}
// Reading a topic also takes its notifications off the lock screen (on Android they are the icon's badge).
async function closeShown(topic:string){
 if(!('serviceWorker' in navigator))return
 const reg=await navigator.serviceWorker.getRegistration()
 for(const n of await reg?.getNotifications?.()||[])if(n.tag.startsWith(`${topic}:`))n.close()
}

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
 return fetch(`${apiBase}/api${path}`,{method:'GET',cache:'no-store',signal,headers:{...await signedHeaders('GET',path,'',identity,deviceFor(identity,topic)),...(after>0?{'Last-Event-ID':String(after)}:{})}})
}
async function encrypt(keyText:string,text:string){const key=await crypto.subtle.importKey('raw',unb64(keyText),{name:'AES-GCM'},false,['encrypt']);const nonce=crypto.getRandomValues(new Uint8Array(12));const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce},key,enc.encode(text));const bytes=new Uint8Array(nonce.length+cipher.byteLength);bytes.set(nonce);bytes.set(new Uint8Array(cipher),nonce.length);return b64url(bytes)}
async function decrypt(keyText:string,text:string){const bytes=unb64(text);const key=await crypto.subtle.importKey('raw',unb64(keyText),{name:'AES-GCM'},false,['decrypt']);const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.slice(0,12)},key,bytes.slice(12));return dec.decode(plain)}
// {"title","body","thread","alert"} (README, "Messages"); anything else is the body. Keep in step with sw.js.
type Content={title:string;body:string;thread:string;alert:boolean|null}
function parseMessage(text:string):Content{
 try{const m=JSON.parse(text);if(m&&typeof m==='object'&&typeof m.body==='string')return {title:typeof m.title==='string'?m.title:'',body:m.body,thread:typeof m.thread==='string'?m.thread:'',alert:typeof m.alert==='boolean'?m.alert:null}}catch{}
 return {title:'',body:text,thread:'',alert:null}
}

// Receives one topic until aborted: stores each message, moves the topic's cursor, then reports it.
type StreamState='connecting'|'live'|'reconnecting'|'revoked'
async function streamTopic(topic:string,identity:Identity,signal:AbortSignal,onState:(state:StreamState)=>void,onMessage:(m:StoredMessage)=>Promise<void>){
 while(!signal.aborted){
  try{
   let cursor=getIdentity()?.lastEvents?.[topic]||0
   const response=await openEvents(topic,identity,cursor,signal)
   if(!response.ok||!response.body)throw Error((await response.text())||`SSE request failed (${response.status})`)
   onState('live')
   const reader=response.body.getReader(),decoder=new TextDecoder();let buffer=''
   while(!signal.aborted){
    const {value,done}=await reader.read();if(done)break
    buffer+=decoder.decode(value,{stream:true}).replaceAll('\r\n','\n')
    let boundary
    while((boundary=buffer.indexOf('\n\n'))>=0){
     const block=buffer.slice(0,boundary);buffer=buffer.slice(boundary+2)
     let event='message',eventID='',data=''
     for(const line of block.split('\n')){if(line.startsWith('event:'))event=line.slice(6).trim();else if(line.startsWith('id:'))eventID=line.slice(3).trim();else if(line.startsWith('data:'))data+=line.slice(5).trim()}
     if(event==='revoked'){onState('revoked');return}
     if(event!=='notification'||!data)continue
     const sequence=Number(eventID);if(!Number.isSafeInteger(sequence)||sequence<=cursor)continue
     const item={...JSON.parse(data) as Omit<StoredMessage,'sequence'>,sequence}
     await saveMessage(item).catch(()=>{})
     if(signal.aborted)return // the cursor is not moved, so the next stream gets it again
     cursor=sequence
     const latest=getIdentity();if(latest){latest.lastEvents={...latest.lastEvents,[topic]:cursor};saveIdentity(latest)}
     await onMessage(item)
    }
   }
  }catch{}
  if(signal.aborted)return
  onState('reconnecting');await new Promise(resolve=>setTimeout(resolve,1500))
 }
}
// Browsers allow 6 HTTP/1.1 connections per site and each stream holds one; HTTP/2 has no such limit.
const maxStreams=(performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming|undefined)?.nextHopProtocol==='http/1.1'?4:Infinity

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

type Panel='topics'|'create'|'join'|'publish'|'options'|'invite'|'certificate'|null
type Shown = StoredMessage & Content
type Thread = { key:string; latest:Shown; earlier:Shown[]; pinned:boolean } // earlier: newest first
const topicKeyName='gopush.topic' // last opened topic
const topicPattern=/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/
const decryptAll=(messages:StoredMessage[],keys:Record<string,string>):Promise<Shown[]>=>Promise.all(messages.map(async m=>({...m,...parseMessage(await decrypt(keys[m.topic_id]||'',m.ciphertext).catch(()=>'[cannot decrypt]'))})))
const threadOf=(m:Shown)=>`${m.topic_id}:${m.thread?`thread:${m.thread}`:m.sequence}`
// One entry per thread, the most recently updated first; a message without a thread is one by itself.
function foldThreads(messages:Shown[]):Thread[]{
 const threads=new Map<string,Shown[]>()
 for(const m of messages){const key=threadOf(m),of=threads.get(key);if(of)of.push(m);else threads.set(key,[m])}
 return [...threads].map(([key,of])=>{
  const [latest,...earlier]=of.sort((a,b)=>b.sequence-a.sequence)
  return {key,latest,earlier,pinned:of.some(m=>m.pinned_at)}
 }).sort((a,b)=>a.latest.topic_id===b.latest.topic_id?b.latest.sequence-a.latest.sequence:b.latest.created_at.localeCompare(a.latest.created_at))
}
function dayLabel(iso:string){
 const d=new Date(iso),today=new Date(),yesterday=new Date();yesterday.setDate(today.getDate()-1)
 if(d.toDateString()===today.toDateString())return 'Today'
 if(d.toDateString()===yesterday.toDateString())return 'Yesterday'
 return d.toLocaleDateString(undefined,{weekday:'short',day:'numeric',month:'short',...(d.getFullYear()!==today.getFullYear()?{year:'numeric'}:{})})
}
const clock=(iso:string)=>new Date(iso).toLocaleTimeString(undefined,{hour:'2-digit',minute:'2-digit'})
const when=(iso:string)=>new Date(iso).toDateString()===new Date().toDateString()?clock(iso):`${dayLabel(iso)} ${clock(iso)}`
function firstTopic(){
 const topics=Object.keys(getIdentity()?.topics||{})
 return [startTopic,localStorage.getItem(topicKeyName)||''].find(t=>topics.includes(t))||topics[0]||''
}

function App(){
 const [identity,setIdentity]=useState<Identity|null>(getIdentity)
 const [topic,setTopic]=useState(firstTopic)
 const [panel,setPanel]=useState<Panel>(startInvite?'join':null)
 const [pinnedOnly,setPinnedOnly]=useState(false)
 const [notice,setNotice]=useState('')
 const [connections,setConnections]=useState<Record<string,StreamState>>({})
 const [messages,setMessages]=useState<Shown[]|null>(null) // of the open topic; null while loading
 const [pins,setPins]=useState<Thread[]>([]) // of every topic
 const [unread,setUnread]=useState<Record<string,number>>({}) // by topic
 const [atNewest,setAtNewest]=useState(true)
 const [visible,setVisible]=useState(!document.hidden)
 const [pushState,setPushState]=useState<string>(()=>!pushSupported?'unsupported':Notification.permission)
 const [certProblem,setCertProblem]=useState(false)
 const feed=useRef<HTMLDivElement>(null)
 const openedTopic=useRef(topic)
 const pinnedKeys=useRef(new Set<string>())
 const topics=Object.keys(identity?.topics||{}), topicList=topics.join(',')
 const activeKey=identity?.topics[topic]||''
 const connection=connections[topic]||'connecting'
 const totalUnread=topics.reduce((n,id)=>n+(unread[id]||0),0)
 const fail=(e:unknown)=>setNotice(errText(e))
 const close=()=>setPanel(null)

 useEffect(()=>{swReady.then(()=>setCertProblem(false)).catch(()=>setCertProblem(/ssl|certificate|security|secure/i.test(swFailure)||!window.isSecureContext))},[])
 useEffect(()=>{if(!notice)return;const t=setTimeout(()=>setNotice(''),8000);return()=>clearTimeout(t)},[notice])
 // keep the server's subscriptions and the worker's keys current on every visit
 useEffect(()=>{if(identity&&pushSupported&&Notification.permission==='granted')enablePush(identity,false).then(()=>setPushState('granted')).catch(fail)},[identity?.privateKey,topicList])
 const reloadPins=async()=>{
  const threads=foldThreads(await decryptAll(await loadPinnedTopics(),getIdentity()?.topics||{})).filter(t=>t.pinned)
  pinnedKeys.current=new Set(threads.map(t=>t.key));setPins(threads)
 }
 useEffect(()=>{void reloadPins().catch(()=>{})},[topicList])
 useEffect(()=>{setAtNewest(true);feed.current?.scrollTo(0,0)},[topic,pinnedOnly])

 // messages of the open topic: the kept ones, plus those its stream delivers meanwhile
 useEffect(()=>{
  openedTopic.current=topic;setMessages(null)
  if(!activeKey)return
  let stopped=false
  void loadMessages(topic).catch(()=>[]).then(kept=>decryptAll(kept,{[topic]:activeKey})).then(kept=>{
   if(!stopped)setMessages(arrived=>[...kept,...(arrived||[]).filter(m=>!kept.some(k=>k.sequence===m.sequence))])
  })
  return()=>{stopped=true}
 },[topic,activeKey])

 // every topic is received, not only the open one, so each has its messages and unread count
 const streamed=(topics.length<=maxStreams?topics:[topic,...topics.filter(t=>t!==topic)].slice(0,maxStreams)).filter(Boolean).sort().join(',')
 useEffect(()=>{
  if(!identity)return
  const controller=new AbortController()
  for(const id of streamed.split(',').filter(Boolean))void streamTopic(id,identity,controller.signal,
   state=>{if(controller.signal.aborted)return;setConnections(c=>({...c,[id]:state}));if(state==='revoked')setNotice(`This device was revoked from ${id}`)},
   async m=>{
    const [shown]=await decryptAll([m],identity.topics)
    if(m.sender_device_id!==deviceFor(identity,id)&&shown.alert!==false){await addUnread(id,m.sequence,shown.thread).catch(()=>{});unreadChannel?.postMessage('');await reloadUnread()}
    if(pinnedKeys.current.has(threadOf(shown)))await reloadPins().catch(()=>{})
    if(openedTopic.current===id)setMessages(previous=>previous?.some(p=>p.sequence===m.sequence)?previous:[...previous||[],shown])
   })
  return()=>{controller.abort();setConnections({})}
 },[identity?.privateKey,JSON.stringify(identity?.deviceIds),streamed])

 const reloadUnread=async()=>setUnread(await unreadCounts().catch(()=>({})))
 useEffect(()=>{
  const reload=()=>{setVisible(!document.hidden);void reloadUnread()}
  reload();document.addEventListener('visibilitychange',reload);unreadChannel?.addEventListener('message',reload)
  return()=>{document.removeEventListener('visibilitychange',reload);unreadChannel?.removeEventListener('message',reload)}
 },[])
 useEffect(()=>showCount(totalUnread),[totalUnread])
 // read = on screen: the topic is open, its newest messages are in view and so is the app
 const reading=!!activeKey&&visible&&!pinnedOnly&&atNewest&&messages!==null
 useEffect(()=>{
  if(!reading)return
  const upTo=Math.max(getIdentity()?.lastEvents?.[topic]||0,...(messages||[]).map(m=>m.sequence))
  void markRead(topic,upTo).then(()=>{unreadChannel?.postMessage('');return reloadUnread()}).then(()=>closeShown(topic)).catch(()=>{})
 },[reading,topic,messages,unread[topic]])

 const openTopic=(id:string)=>{localStorage.setItem(topicKeyName,id);setTopic(id);setPinnedOnly(false);close()}
 // Start from the stored identity, not the rendered one: it has the current SSE cursors.
 const addTopic=(i:Identity,id:string,deviceId:string,key:string)=>{i.lastEvents=getIdentity()?.lastEvents;i.deviceId=deviceId;i.deviceIds={...i.deviceIds,[id]:deviceId};i.topics={...i.topics,[id]:key};saveIdentity(i);persistStorage();setIdentity(i);openTopic(id)}
 const createTopic=async(id:string)=>{
  const i=getIdentity()||await newIdentity()
  const t=await call<{id:string;device_id:string}>('/topics','POST',{id,owner_public_key:i.publicKey},i,'')
  addTopic(i,t.id,t.device_id,b64(crypto.getRandomValues(new Uint8Array(32))));setNotice(`Topic created: ${t.id}`)
 }
 const joinTopic=async(invite:Invite)=>{
  if(unb64(invite.group_key).length!==32)throw Error('The topic key must be 32 bytes')
  const i=getIdentity()||await newIdentity()
  const r=await fetch(`${apiBase}/api/topics/${encodeURIComponent(invite.topic_id)}/devices`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({access_code:invite.access_code,public_key:i.publicKey})})
  const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.errors||r.statusText)
  addTopic(i,invite.topic_id,d.id,invite.group_key);setNotice(`Joined ${invite.topic_id}`)
 }
 const publish=async(text:string)=>{
  if(!identity)throw Error('Set up a device first')
  await call(`/topics/${encodeURIComponent(topic)}/notifications`,'POST',{ciphertext:await encrypt(activeKey,text)},identity,deviceFor(identity,topic))
  close();setNotice('Published')
 }
 const createInvite=async()=>{
  if(!identity)throw Error('Create or join a topic first')
  const r=await call<{access_code:string;expires_at:string}>(`/topics/${encodeURIComponent(topic)}/invites`,'POST',undefined,identity,deviceFor(identity,topic))
  const invite:Invite={topic_id:topic,access_code:r.access_code,group_key:activeKey}
  return {link:`${location.origin}/#join=${b64url(enc.encode(JSON.stringify(invite)))}`,expires:r.expires_at}
 }
 const doPush=useMutation({mutationFn:async()=>{if(!identity)throw Error('Join a topic first');setNotice(await enablePush(identity,true));setPushState(Notification.permission)},onError:e=>{fail(e);if(pushSupported)setPushState(Notification.permission)}})
 const doUnpush=useMutation({mutationFn:async()=>{await disablePush(identity);setPushState('default');setNotice('Notifications off on this device')},onError:fail})
 const reset=async()=>{
  if(!confirm('Forget this device? Its keys and kept messages, pinned ones too, are deleted from this browser and it leaves every topic.'))return
  await disablePush(identity).catch(()=>{});localStorage.removeItem(stateKey);localStorage.removeItem(topicKeyName);await syncTopicKeys(null).catch(()=>{});await clearMessages().catch(()=>{});await clearUnread().catch(()=>{})
  setPins([]);setUnread({});setPinnedOnly(false);setIdentity(null);setTopic('');close();setNotice('Local identity cleared')
 }

 const threads=useMemo(()=>foldThreads(messages||[]),[messages])
 const pinnedNow=new Set(pins.map(t=>t.key))
 const togglePin=async(t:Thread)=>{
  try{
   if(pinnedNow.has(t.key)){for(const m of pins.filter(p=>p.key===t.key).flatMap(p=>[p.latest,...p.earlier]))if(m.pinned_at)await setPinned(m.topic_id,m.sequence,false)}
   else await setPinned(t.latest.topic_id,t.latest.sequence,true)
   await reloadPins()
  }catch(e){fail(e)}
 }
 const removeAll=async(list:Thread[])=>{
  const gone=list.flatMap(t=>[t.latest,...t.earlier]),ids=new Set(gone.map(m=>m.id))
  await deleteMessages(gone);setMessages(p=>p&&p.filter(m=>!ids.has(m.id)));await reloadPins()
 }
 const remove=(t:Thread)=>{if(!pinnedNow.has(t.key)||confirm('This message is pinned. Delete it from this device?'))void removeAll([t]).catch(fail)}
 const clearable=threads.filter(t=>!pinnedNow.has(t.key))
 const clear=async()=>{
  if(!confirm(`Delete ${clearable.length} kept messages of “${topic}” from this device? Pinned messages stay.`))return
  try{await removeAll(clearable);close()}catch(e){fail(e)}
 }

 const here=unread[topic]||0, elsewhere=totalUnread-here
 const shown=pinnedOnly?pins:threads
 const pushHint=pushState==='unsupported'?(isIOS&&!standalone?'On iPhone, add gopush to the Home Screen (Share → Add to Home Screen) and open it from there to get notifications.':'This browser cannot receive push notifications.'):pushState==='denied'?'Notifications are blocked for this site: allow them in the browser or app settings.':''
 const status={connecting:'Connecting…',live:'Live',reconnecting:'Reconnecting…',revoked:'Device revoked'}[connection]
 const pushButton=(className:string)=><button className={className} disabled={doPush.isPending} onClick={()=>{close();doPush.mutate()}}><Icon name="bell"/><span>Turn on notifications</span></button>

 return <div className="app">
  <header className="topbar">
   <button className="icon" aria-label={elsewhere?`Topics (${elsewhere} new in other topics)`:'Topics'} onClick={()=>setPanel('topics')}><Icon name="menu"/>{elsewhere>0&&<span className="count">{countText(elsewhere)}</span>}</button>
   <div className="heading"><h1>{pinnedOnly?'Pinned':topic||'gopush'}</h1>{pinnedOnly?<small>All topics, on this device</small>:activeKey&&<small role="status" className={connection==='live'?'live':'wait'}>{status}</small>}</div>
   {topics.length>0&&<button className="icon pins" aria-label={`Pinned messages (${pins.length})`} aria-pressed={pinnedOnly} onClick={()=>setPinnedOnly(!pinnedOnly)}><Icon name="pin"/>{pins.length>0&&pins.length}</button>}
   {activeKey&&!pinnedOnly&&<><button className="icon" aria-label="Publish a notification" onClick={()=>setPanel('publish')}><Icon name="send"/></button>
   <button className="icon" aria-label="Topic options" onClick={()=>setPanel('options')}><Icon name="more"/></button></>}
  </header>
  {certProblem&&<div className="banner"><span>This device does not trust the server, so notifications cannot work.</span><button onClick={()=>setPanel('certificate')}>Fix</button></div>}
  <div className="feed-wrap">
   {here>0&&(pinnedOnly||!atNewest)&&<button className="primary jump" onClick={()=>{if(pinnedOnly)setPinnedOnly(false);else feed.current?.scrollTo({top:0})}}><Icon name="up"/>{countText(here)} new</button>}
   <main className="feed" ref={feed} onScroll={e=>setAtNewest(e.currentTarget.scrollTop<40)}>
    {topics.length===0?<div className="empty"><h2>No topics yet</h2><p>Start a topic, or join one with an invite link from another device.</p><button className="primary" onClick={()=>setPanel('create')}>New topic</button><button className="secondary" onClick={()=>setPanel('join')}>Join with an invite</button></div>
    :pinnedOnly&&shown.length===0?<div className="empty"><h2>Nothing pinned</h2><p>Pin a message to keep it here. Pins stay on this device only.</p></div>
    :!pinnedOnly&&messages?.length===0?<div className="empty"><h2>No messages</h2><p>New ones appear here and stay on this device until you delete them.</p>{pushState==='default'&&pushButton('secondary row-button')}</div>
    :shown.map((t,index)=>{
     const m=t.latest,{title,body}=m,day=dayLabel(m.created_at),pinned=pinnedNow.has(t.key)
     const own=!!identity&&m.sender_device_id===deviceFor(identity,m.topic_id)
     return <React.Fragment key={t.key}>
      {(index===0||dayLabel(shown[index-1].latest.created_at)!==day)&&<div className="day">{day}</div>}
      <article className={pinned?'message pinned':'message'}>
       <div className="text">{title&&<h2>{title}</h2>}<p>{body}</p><div className="meta">{pinnedOnly&&`${m.topic_id} · `}<time dateTime={m.created_at} title={new Date(m.created_at).toLocaleString()}>{clock(m.created_at)}</time>{own&&' · sent from this device'}</div>
        {t.earlier.length>0&&<details className="earlier"><summary>{t.earlier.length===1?'1 earlier update':`${t.earlier.length} earlier updates`}</summary>
         <ol>{t.earlier.map(e=><li key={e.id}><time dateTime={e.created_at}>{when(e.created_at)}</time><div>{e.title&&<b>{e.title}</b>}<p>{e.body}</p></div></li>)}</ol>
        </details>}</div>
       <div className="actions"><button className="icon" aria-label="Pin message" aria-pressed={pinned} onClick={()=>void togglePin(t)}><Icon name="pin"/></button><button className="icon" aria-label="Delete message from this device" onClick={()=>remove(t)}><Icon name="trash"/></button></div>
      </article>
     </React.Fragment>})}
   </main>
  </div>
  {notice&&<div className="toast" role="status"><span>{notice}</span><button className="icon" aria-label="Dismiss" onClick={()=>setNotice('')}><Icon name="close"/></button></div>}

  {panel==='topics'&&<Dialog label="Topics" variant="drawer" onClose={close}>
   <nav className="topics">
    {topics.map(id=><button key={id} className="row-button" aria-current={!pinnedOnly&&id===topic} onClick={()=>openTopic(id)}><span>{id}</span>{unread[id]>0&&<b className="count" aria-label={`${unread[id]} new`}>{countText(unread[id])}</b>}</button>)}
    {topics.length===0&&<p className="hint">No topics yet.</p>}
   </nav>
   <div className="foot">
    <button className="row-button" onClick={()=>setPanel('create')}><Icon name="plus"/><span>New topic</span></button>
    <button className="row-button" onClick={()=>setPanel('join')}><Icon name="link"/><span>Join with an invite</span></button>
    {topics.length>0&&pushState==='default'&&pushButton('row-button')}
    {pushState==='granted'&&<button className="row-button" disabled={doUnpush.isPending} onClick={()=>{close();doUnpush.mutate()}}><Icon name="bell"/><span>Turn off notifications</span></button>}
    {pushHint&&<p className="hint">{pushHint}</p>}
    {identity&&<button className="row-button danger" onClick={()=>void reset()}><Icon name="trash"/><span>Reset device</span></button>}
   </div>
  </Dialog>}
  {panel==='create'&&<Dialog label="New topic" onClose={close}><CreateForm existing={topics} onCreate={createTopic}/></Dialog>}
  {panel==='join'&&<Dialog label="Join with an invite" onClose={close}><JoinForm initial={startInvite} onJoin={joinTopic}/></Dialog>}
  {panel==='publish'&&<Dialog label={`Publish to ${topic}`} onClose={close}><PublishForm onPublish={publish}/></Dialog>}
  {panel==='options'&&<Dialog label={topic} onClose={close}>
   <p>Device <code>{identity&&deviceFor(identity,topic)}</code></p>
   <div><button className="row-button" onClick={()=>setPanel('invite')}><Icon name="link"/><span>Invite a device</span></button>
   <button className="row-button danger" disabled={clearable.length===0} onClick={()=>void clear()}><Icon name="trash"/><span>Clear messages, keep pinned</span></button></div>
  </Dialog>}
  {panel==='invite'&&<Dialog label={`Invite to ${topic}`} onClose={close}><InvitePanel onCreate={createInvite}/></Dialog>}
  {panel==='certificate'&&<Dialog label="Install the lab certificate" onClose={close}><p>Without it the browser will not install gopush as an app or turn on notifications. Download <a href={`http://${location.hostname}/lab-push-ca.crt`}>the lab certificate</a> and install it as a CA certificate (Android: Settings › Security › Install from storage › CA certificate; Windows without admin: <code>certutil -user -addstore Root lab-push-ca.crt</code>), check its SHA-256 fingerprint, then reopen this page.</p></Dialog>}
 </div>
}

const FormError=({error}:{error:unknown})=>error?<p className="error" role="alert">{errText(error)}</p>:null

function CreateForm({existing,onCreate}:{existing:string[];onCreate:(id:string)=>Promise<void>}){
 const [id,setId]=useState('')
 const create=useMutation({mutationFn:()=>onCreate(id)})
 const problem=existing.includes(id)?'This device is already in that topic.':id&&!topicPattern.test(id)?'Use letters, numbers, dots, dashes and underscores, starting with a letter or number.':''
 return <form onSubmit={e=>{e.preventDefault();if(id&&!problem&&!create.isPending)create.mutate()}}>
  <label>Topic ID<input data-autofocus value={id} onChange={e=>setId(e.target.value.trim())} placeholder="team-alerts" maxLength={128} autoCapitalize="none" autoCorrect="off" spellCheck={false}/></label>
  {problem&&<p className="error">{problem}</p>}<FormError error={create.error}/>
  <button className="primary" disabled={!id||!!problem||create.isPending}>Create topic</button>
 </form>
}

function JoinForm({initial,onJoin}:{initial:Invite|null;onJoin:(invite:Invite)=>Promise<void>}){
 const [link,setLink]=useState('')
 const [manual,setManual]=useState<Invite>({topic_id:'',access_code:'',group_key:''})
 const join=useMutation({mutationFn:onJoin})
 const typed=manual.topic_id&&manual.access_code&&manual.group_key?manual:null
 const invite=link.trim()?parseInvite(link):typed||initial
 const field=(name:keyof Invite,label:string,placeholder:string)=><label>{label}<input value={manual[name]} onChange={e=>setManual({...manual,[name]:e.target.value.trim()})} placeholder={placeholder} autoCapitalize="none" autoCorrect="off" spellCheck={false}/></label>
 return <form onSubmit={e=>{e.preventDefault();if(invite&&!join.isPending)join.mutate(invite)}}>
  <label>Invite link<input data-autofocus={initial?undefined:''} value={link} onChange={e=>setLink(e.target.value)} placeholder={initial?'Invite loaded':'https://…/#join=…'} autoCapitalize="none" autoCorrect="off" spellCheck={false}/></label>
  {link.trim()&&!invite&&<p className="error">That is not a gopush invite link.</p>}
  <details><summary>Type the details instead</summary>{field('topic_id','Topic ID','team-alerts')}{field('access_code','Invite code','One-time code')}{field('group_key','Topic key','Shared by the inviter')}</details>
  <FormError error={join.error}/>
  <button className="primary" data-autofocus={initial?'':undefined} disabled={!invite||join.isPending}>{invite?`Join ${invite.topic_id}`:'Join topic'}</button>
 </form>
}

function PublishForm({onPublish}:{onPublish:(text:string)=>Promise<void>}){
 const [text,setText]=useState('')
 const send=useMutation({mutationFn:()=>onPublish(text)})
 return <form onSubmit={e=>{e.preventDefault();if(text.trim()&&!send.isPending)send.mutate()}}>
  <label>Message<textarea data-autofocus value={text} onChange={e=>setText(e.target.value)} onKeyDown={e=>{if(e.key==='Enter'&&(e.ctrlKey||e.metaKey))e.currentTarget.form?.requestSubmit()}}/></label>
  <FormError error={send.error}/>
  <button className="primary" disabled={!text.trim()||send.isPending}>Publish</button>
 </form>
}

function InvitePanel({onCreate}:{onCreate:()=>Promise<{link:string;expires:string}>}){
 const [copied,setCopied]=useState('')
 const create=useMutation({mutationFn:onCreate})
 if(!create.data)return <><p>Makes a link that lets one device join. It contains the topic key: send it only over a channel you trust.</p><FormError error={create.error}/><button className="primary" disabled={create.isPending} onClick={()=>create.mutate()}>Create invite link</button></>
 const {link,expires}=create.data
 return <><label>Invite link<textarea readOnly value={link} onFocus={e=>e.currentTarget.select()}/></label>
  <p>Single use, expires {new Date(expires).toLocaleString()}. It contains the topic key: send it only over a channel you trust.</p>
  <button className="primary" onClick={()=>void navigator.clipboard.writeText(link).then(()=>setCopied('Copied')).catch(()=>setCopied('Select the link and copy it'))}>{copied||'Copy link'}</button></>
}
const queryClient=new QueryClient()
const rootRoute=createRootRoute({component:()=> <QueryClientProvider client={queryClient}><Outlet/></QueryClientProvider>})
const indexRoute=createRoute({getParentRoute:()=>rootRoute,path:'/',component:App})
const routeTree=rootRoute.addChildren([indexRoute]);const router=createRouter({routeTree})
declare module '@tanstack/react-router' { interface Register { router:typeof router } }
createRoot(document.getElementById('root')!).render(<React.StrictMode><RouterProvider router={router}/></React.StrictMode>)
