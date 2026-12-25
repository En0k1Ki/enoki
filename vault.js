const enc=new TextEncoder(), dec=new TextDecoder(), random=n=>crypto.getRandomValues(new Uint8Array(n));
const b64=a=>Array.from(new Uint8Array(a)).reduce((s,b)=>s+String.fromCharCode(b),'');
const pack=a=>btoa(b64(a)), unpack=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function derive(pass,salt){
 const raw=await crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},raw,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])
}
async function seal(key,salt,notes){
 const iv=random(12), data=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,enc.encode(JSON.stringify(notes)));
 return JSON.stringify({v:1,s:pack(salt),i:pack(iv),d:pack(data)})
}
async function unlock(raw,pass){
 const a=JSON.parse(raw);if(a.v!==1)throw Error();
 const salt=unpack(a.s),key=await derive(pass,salt),notes=JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:unpack(a.i)},key,unpack(a.d))));
 if(!notes||Array.isArray(notes)||typeof notes!=='object'||Object.entries(notes).some(([d,t])=>!/^\d{4}-\d{2}-\d{2}$/.test(d)||typeof t!=='string'))throw Error();
 return {salt,key,notes}
}
