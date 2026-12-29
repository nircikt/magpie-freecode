import{parentPort as nt}from"node:worker_threads";import{spawn as Ot}from"node:child_process";import{win32 as vt}from"node:path";import{randomBytes as yt,X509Certificate as z}from"node:crypto";var lt=32769,ut=32770,V=1073741831,ot=1073741835,Tt=1073741833,l={RSA:1,SHA256:11,AES:6,NULL:16,RSASSA:20,CFB:67,ECC:35,ECDSA:24},k={CREATE_PRIMARY:305,ACTIVATE_CREDENTIAL:327,NV_READ:334,POLICY_SECRET:337,FLUSH_CONTEXT:357,NV_READ_PUBLIC:361,READ_PUBLIC:371,START_AUTH_SESSION:374},ft=Buffer.from("837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa","hex"),Q=8192,K=3072,at=4,At=4,It=9e4,v=Buffer.alloc(0),R=(...t)=>Buffer.concat(t);function C(t){let n=Buffer.alloc(2);return n.writeUInt16BE(t),n}function U(t){let n=Buffer.alloc(4);return n.writeUInt32BE(t),n}function g(t=v){return R(C(t.length),t)}var a=class extends Error{constructor(n=0){super("TPM command unavailable"),this.name="TpmResponseError",this.code=n}get authorizationDenied(){return[142,162].includes(this.code&191)||[2337,293,303].includes(this.code)}},M=class{constructor(n){this.b=n,this.i=0}take(n){if(!Number.isSafeInteger(n)||n<0||this.i+n>this.b.length)throw new a;let e=this.i;return this.i+=n,this.b.subarray(e,this.i)}u16(){return this.take(2).readUInt16BE()}u32(){return this.take(4).readUInt32BE()}b2(n=Q){let e=this.u16();if(e>n)throw new a;return this.take(e)}get rest(){return this.b.length-this.i}};function ht(t,{nonce:n=v,attributes:e=0,auth:r=v}={}){return R(U(t),g(n),Buffer.from([e]),g(r))}function X(t=v){return ht(Tt,{auth:t})}function _t(t,n=[],e=v,r=[]){let w=r.length?R(...r):v,u=R(...n.map(U),...w.length?[U(w.length),w]:[],e),s=10+u.length;if(s>Q)throw new a;return R(C(w.length?ut:lt),U(s),U(t),u)}function Rt(t,{handles:n=0,authCount:e=0}={}){if(!Buffer.isBuffer(t)||t.length<10||t.length>Q)throw new a;let r=new M(t),w=r.u16(),u=r.u32(),s=r.u32();if(u!==t.length)throw new a;if(s!==0)throw new a(s);if(w!==(e?ut:lt))throw new a;let I=Array.from({length:n},()=>r.u32()),S=r.take(e?r.u32():r.rest);for(let y=0;y<e;y++)r.b2(64),r.take(1),r.b2(64);if(r.rest)throw new a;return{handles:I,params:new M(S)}}function Z(t,n){if(t!==String(t)||t.length===0||t.length>Math.ceil(n/3)*4||!/^[A-Za-z0-9+/]+={0,2}$/.test(t))throw new a;let e=Buffer.from(t,"base64");if(e.length===0||e.length>n||e.toString("base64")!==t)throw new a;return e}function ct(t,n){let e=Z(t,n+2),r=new M(e);if(!r.b2(n).length||r.rest)throw new a;return e}var $t=[{type:l.RSA,index:29360130,handle:2164326401},{type:l.ECC,index:29360138,handle:2164326402}];function Lt(t){let n=R(C(l.AES),C(128),C(l.CFB),C(l.NULL));return g(R(C(t),C(l.SHA256),U(196786),g(ft),n,...t===l.RSA?[C(2048),U(0),g(Buffer.alloc(256))]:[C(3),C(l.NULL),g(Buffer.alloc(32)),g(Buffer.alloc(32))]))}function Nt(t){return g(R(C(l.ECC),C(l.SHA256),U(328818),g(),C(l.NULL),C(l.ECDSA),C(l.SHA256),C(3),C(l.NULL),g(t),g(Buffer.alloc(32))))}function Bt(t){let n=new M(t),e=new M(n.b2());if(n.rest)throw new a;let r=e.u16();if(![l.RSA,l.ECC].includes(r)||e.u16()!==l.SHA256||e.u32()!==196786||!e.b2(64).equals(ft)||e.u16()!==l.AES||e.u16()!==128||e.u16()!==l.CFB||e.u16()!==l.NULL)throw new a;let w;if(r===l.RSA){if(e.u16()!==2048)throw new a;let u=e.u32()||65537,s=e.b2(256);if(s.length!==256||u!==65537)throw new a;w={kty:"RSA",n:s.toString("base64url"),e:"AQAB"}}else{if(e.u16()!==3||e.u16()!==l.NULL)throw new a;let u=e.b2(32),s=e.b2(32);if(u.length!==32||s.length!==32)throw new a;w={kty:"EC",crv:"P-256",x:u.toString("base64url"),y:s.toString("base64url")}}if(e.rest)throw new a;return w}function st(t,n){let e=Bt(t),r=n.publicKey.export({format:"jwk"});return Object.keys(e).every(w=>e[w]===r[w])}function Pt(t){let n=new M(t),e=new M(n.b2());if(n.rest||e.u16()!==l.ECC||e.u16()!==l.SHA256||e.u32()!==328818||e.b2().length||e.u16()!==l.NULL||e.u16()!==l.ECDSA||e.u16()!==l.SHA256||e.u16()!==3||e.u16()!==l.NULL||e.b2(32).length!==32||e.b2(32).length!==32||e.rest)throw new a}async function q(t,{random:n=yt,lifetimeMs:e=It}={}){if(!t||!(t.submit instanceof Function)||!(t.close instanceof Function))return null;let r=new Set,w=!1,u=!1,s,I,S,y;async function h(i,E,b,p=[],c=0){if(w)throw new a;let o=await t.submit(_t(i,E,b,p));return Rt(o,{handles:c,authCount:p.length})}function W(i,E){let b=i>>>24;if(!E.includes(b)||r.has(i)||r.size>=At)throw new a;return r.add(i),i}async function H(i){if(r.delete(i))try{await h(k.FLUSH_CONTEXT,[i],v)}catch{}}function P(){return s??=(async()=>{clearTimeout(y);for(let i of[...r].reverse())await H(i);w=!0,S&&S.fill(0);try{await t.close()}catch{}})(),s}function f(){return I?I.then(P,P):P()}async function d(i){let{params:E}=await h(k.NV_READ_PUBLIC,[i],v),b=new M(E.b2());if(b.u32()!==i)throw new a;b.u16();let p=b.u32();b.b2();let c=b.u16();if(b.rest||c===0||c>K||(p&33816576)!==33816576)throw new a;let o=[];for(let x=0;x<c;){let N=Math.min(512,c-x),{params:O}=await h(k.NV_READ,[i,i],R(C(N),C(x)),[X()]),B=O.b2(N);if(!B.length||O.rest)throw new a;o.push(B),x+=B.length}return R(...o)}async function m(i,E,b){let p=await h(k.CREATE_PRIMARY,[i],R(g(R(g(b),g())),E,g(),U(0)),[X()],1),c=W(p.handles[0],[128]),o=g(p.params.b2());return{handle:c,pub:o}}let _,T,A,L;try{for(let p of $t){let c;try{c=new z(await d(p.index))}catch{if(t.certificates instanceof Function)try{c=(await t.certificates()).map(N=>new z(Z(N,K))).find(N=>N.publicKey.asymmetricKeyType===(p.type===l.RSA?"rsa":"ec"))}catch{}}if(!c)continue;try{let x=await h(k.READ_PUBLIC,[p.handle],v);if(st(g(x.params.b2()),c)){_=p.handle,T=c;break}}catch{}let o;try{if(o=await m(ot,Lt(p.type),v),st(o.pub,c)){_=o.handle,T=c;break}}catch(x){if(x instanceof a&&x.authorizationDenied)throw x}finally{o&&o.handle!==_&&await H(o.handle)}}if(!T||_===void 0)throw new a;L=[T.raw.toString("base64")];let i=[];if(!T.checkIssued(T)||!T.verify(T.publicKey)){let p=[];for(let o=29360384;o<29360388;o++)try{p.push(await d(o))}catch{break}let c=R(...p);for(let o=0;o+2<=c.length&&i.length<7&&c[o]===48;){let x=c[o+1],N=2;if(x&128){let B=x&127;if(B<1||B>2||o+2+B>c.length)break;x=c.readUIntBE(o+2,B),N+=B}let O=o+N+x;if(N+x>K||O>c.length)break;try{i.push(new z(c.subarray(o,O)))}catch{break}o=O}}if(t.certificateChain instanceof Function)try{let p=await t.certificateChain(L[0]);for(let c of p.slice(0,at-1))i.push(new z(Z(c,K)))}catch{}let E=T;for(let p=1;p<at;p++){let c=i.find(o=>o.ca&&!L.includes(o.raw.toString("base64"))&&E.checkIssued(o)&&E.verify(o.publicKey));if(!c)break;L.push(c.raw.toString("base64")),E=c}S=n(32);let b=n(32);if(!Buffer.isBuffer(S)||S.length!==32||!Buffer.isBuffer(b)||b.length!==32)throw new a;A=await m(V,Nt(b),S),Pt(A.pub)}catch{return await f(),null}y=setTimeout(()=>{f()},e),y.unref?.();async function F(i){let E;try{let{challengeId:b,credentialBlob:p,encryptedSecret:c}=i||{};if(b!==String(b)||b.length<1||b.length>256||/[^A-Za-z0-9_.:-]/.test(b))throw new a;let o=ct(p,512),x=ct(c,512),N=n(32),O=await h(k.START_AUTH_SESSION,[V,V],R(g(N),g(),Buffer.from([1]),C(l.NULL),C(l.SHA256)),[],1);if(E=W(O.handles[0],[3]),O.params.b2(64),O.params.rest)throw new a;await h(k.POLICY_SECRET,[ot,E],R(g(),g(),g(),U(0)),[X()]);let B=await h(k.ACTIVATE_CREDENTIAL,[A.handle,_],R(o,x),[X(S),ht(E,{nonce:n(32),attributes:1})]),it=B.params.b2(32);if(it.length!==32||B.params.rest)throw new a;return{challengeId:b,secret:it.toString("base64")}}finally{E!==void 0&&await H(E),await P()}}function j(i){return w||u||s?Promise.reject(new a):(u=!0,clearTimeout(y),I=F(i),I)}return{enrollment:{kind:"tpm2",ekCertChain:L,akPublic:A.pub.toString("base64")},activate:j,close:f}}var mt=8192,wt=24576,bt=3072,Ut=4,Mt=8e3,Dt=8e3,Ht=new Set([305,327,334,337,357,361,371,374]),Wt=String.raw`
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$WarningPreference='SilentlyContinue'
$source=@'
using System;
using System.Runtime.InteropServices;
public static class FreecodeTbs {
  [StructLayout(LayoutKind.Sequential)]
  public struct Params2 { public UInt32 version; public UInt32 flags; }
  [DllImport("tbs.dll")] public static extern UInt32 Tbsi_Context_Create(ref Params2 p, out IntPtr context);
  [DllImport("tbs.dll")] public static extern UInt32 Tbsip_Context_Close(IntPtr context);
  [DllImport("tbs.dll")] public static extern UInt32 Tbsip_Submit_Command(IntPtr context, UInt32 locality, UInt32 priority, byte[] command, UInt32 commandSize, [Out] byte[] response, ref UInt32 responseSize);
  public static bool Allowed(byte[] b) {
    if (b.Length < 10 || b.Length > 8192) return false;
    int size=(b[2]<<24)|(b[3]<<16)|(b[4]<<8)|b[5];
    if (size!=b.Length || b[0]!=0x80 || (b[1]!=1 && b[1]!=2)) return false;
    int cc=(b[6]<<24)|(b[7]<<16)|(b[8]<<8)|b[9];
    switch(cc) {
      case 0x131: case 0x147: case 0x14e: case 0x151: case 0x165: case 0x169: case 0x173: case 0x176: return true;
      default: return false;
    }
  }
}
'@
$ctx=[IntPtr]::Zero
try {
  Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop | Out-Null
  $par=New-Object FreecodeTbs+Params2
  $par.version=2
  $par.flags=4  # includeTpm20, no requestRaw; retain TBS resource management
  $code=[FreecodeTbs]::Tbsi_Context_Create([ref]$par,[ref]$ctx)
  if($code -ne 0){throw "TBS unavailable"}
  [Console]::WriteLine('READY')
  while($null -ne ($line=[Console]::ReadLine())) {
    if($line -eq 'CLOSE'){break}
    if($line.Length -gt 24576){[Console]::WriteLine('ERROR');continue}
    try {
      if($line -eq 'CERTS') {
        # Public manufacturer EK certificates only. No owner/endorsement
        # auth values, keys, serials, computer names, or output logged.
        $arr=@()
        if(Get-Command Get-TpmEndorsementKeyInfo -ErrorAction SilentlyContinue) {
          $info=Get-TpmEndorsementKeyInfo -HashAlgorithm Sha256 -ErrorAction Stop
          foreach($cert in (@($info.ManufacturerCertificates) | Select-Object -First 4)) {
            if($cert -and $cert.RawData -and $cert.RawData.Length -le 3072) {
              $arr+= [Convert]::ToBase64String($cert.RawData)
            }
          }
        }
        [Console]::WriteLine('CERTS:'+($arr -join ','))
        continue
      }
      if($line.StartsWith('CHAIN:')) {
        # Resolve at most three public issuer certificates through the local CA
        # stores only. No network/AIA lookup and no unrelated certificates.
        $der=[Convert]::FromBase64String($line.Substring(6))
        if($der.Length -gt 3072){throw "Invalid certificate"}
        $current=New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (,$der)
        $chain=@()
        for($i=0;$i -lt 3;$i++){
          $issuer=[Convert]::ToBase64String($current.IssuerName.RawData)
          if($issuer -eq [Convert]::ToBase64String($current.SubjectName.RawData)){break}
          $next=Get-ChildItem -Path Cert:\LocalMachine\CA,Cert:\CurrentUser\CA -ErrorAction SilentlyContinue | Where-Object {
            $_.RawData.Length -le 3072 -and [Convert]::ToBase64String($_.SubjectName.RawData) -eq $issuer
          } | Select-Object -First 1
          if(!$next){break}
          $chain+=[Convert]::ToBase64String($next.RawData)
          $current=$next
        }
        [Console]::WriteLine('CHAIN:'+($chain -join ','))
        continue
      }
      if(!$line.StartsWith('TPM:')){throw "Invalid request"}
      $cmd=[Convert]::FromBase64String($line.Substring(4))
      if(![FreecodeTbs]::Allowed($cmd)){throw "Invalid command"}
      $buf=New-Object byte[] 8192
      $len=[uint32]$buf.Length
      $rc=[FreecodeTbs]::Tbsip_Submit_Command($ctx,0,200,$cmd,[uint32]$cmd.Length,$buf,[ref]$len)
      if($rc -ne 0 -or $len -lt 10 -or $len -gt $buf.Length){throw "TBS rejected command"}
      [Console]::WriteLine('TPM:'+ [Convert]::ToBase64String($buf,0,[int]$len))
    } catch { [Console]::WriteLine('ERROR') }
  }
} catch { [Console]::WriteLine('ERROR') }
finally { if($ctx -ne [IntPtr]::Zero){[void][FreecodeTbs]::Tbsip_Context_Close($ctx)} }
`;function kt(t){let n=[t.SystemRoot,t.WINDIR].find(e=>e===String(e)&&/^[A-Za-z]:[\\/]/.test(e))||"C:\\Windows";return vt.join(n,"System32","WindowsPowerShell","v1.0","powershell.exe")}function D(){return new Error("Windows TPM unavailable")}function J(t,n){if(t!==String(t)||t.length>Math.ceil(n/3)*4||!/^[A-Za-z0-9+/]+={0,2}$/.test(t))throw D();let e=Buffer.from(t,"base64");if(!e.length||e.length>n||e.toString("base64")!==t)throw D();return e}function dt(t){if(t==="")return[];let n=t.split(",");if(n.length>Ut)throw D();for(let e of n)J(e,bt);return n}function Ft(t){if(!Buffer.isBuffer(t)||t.length<10||t.length>mt||![32769,32770].includes(t.readUInt16BE(0))||t.readUInt32BE(2)!==t.length||!Ht.has(t.readUInt32BE(6)))throw D()}async function jt({platform:t=process.platform,environment:n=process.env,spawnProcess:e=Ot,connectTimeoutMs:r=Dt,commandTimeoutMs:w=Mt}={}){if(t!=="win32")return null;let u;try{u=e(kt(n),["-NoLogo","-NoProfile","-NonInteractive","-EncodedCommand",Buffer.from(Wt,"utf16le").toString("base64")],{windowsHide:!0,shell:!1,stdio:["pipe","pipe","ignore"]})}catch{return null}let s,I="",S=!1,y;function h(f){if(!S){if(S=!0,s){let d=s;s=void 0,clearTimeout(d.timer),d.reject(f||D())}try{u.stdin.destroy()}catch{}try{u.kill()}catch{}}}function W(f){if(!s||f.length>wt){h();return}let d=s;s=void 0,clearTimeout(d.timer),f==="ERROR"?d.reject(D()):d.resolve(f)}u.on("error",h),u.on("exit",()=>h()),u.stdin.on("error",h),u.stdout.on("error",h),u.stdout.setEncoding("utf8"),u.stdout.on("data",f=>{if(!S){if(f!==String(f)||I.length+f.length>wt){h();return}for(I+=f;;){let d=I.indexOf(`
`);if(d<0)break;let m=I.slice(0,d).replace(/\r$/,"");if(I=I.slice(d+1),W(m),S)break}}});function H(f,d){return S||s?Promise.reject(D()):new Promise((m,_)=>{let T=setTimeout(()=>h(D()),f);if(T.unref?.(),s={resolve:m,reject:_,timer:T},d!==void 0)try{u.stdin.write(d+`
`,A=>{A&&h(A)})}catch(A){h(A)}})}try{if(await H(r)!=="READY")throw D()}catch{return h(),null}async function P(f,d){let m=await H(w,f);if(!m.startsWith(d))throw h(),D();return m.slice(d.length)}return{async submit(f){Ft(f);let d=await P("TPM:"+f.toString("base64"),"TPM:");return J(d,mt)},async certificates(){return y||(y=dt(await P("CERTS","CERTS:"))),y},async certificateChain(f){return J(f,bt),dt(await P("CHAIN:"+f,"CHAIN:"))},async close(){if(S)return;try{u.stdin.end(`CLOSE
`)}catch{}let f=setTimeout(()=>h(),1e3);f.unref?.(),u.once("exit",()=>clearTimeout(f))}}}async function pt({transportFactory:t=jt,...n}={}){let e=await t(n);return e?q(e):null}import{constants as tt}from"node:fs";import{open as zt}from"node:fs/promises";import{setTimeout as Kt}from"node:timers/promises";var Xt="/dev/tpmrm0",G=8192,et=10,qt=2e4,Yt=2e3,Gt=2e3,St=20,gt=new Set([32769,32770]),Vt=new Set([305,327,334,337,357,361,371,374]);function $(){return new Error("TPM transport unavailable")}function Zt(t){return Buffer.isBuffer(t)&&t.length>=et&&t.length<=G&&gt.has(t.readUInt16BE(0))&&t.readUInt32BE(2)===t.length&&Vt.has(t.readUInt32BE(6))}function Qt(t){let n=t.readUInt32BE(2);if(!gt.has(t.readUInt16BE(0))||n<et||n>G)throw $();return n}function Y(t,n){let e;return Promise.race([t,new Promise((r,w)=>{e=setTimeout(()=>w($()),n)})]).finally(()=>clearTimeout(e))}async function Jt({platform:t=process.platform,openDevice:n=zt,onUnavailable:e,wait:r=Kt,commandTimeoutMs:w=qt,closeTimeoutMs:u=Yt,openTimeoutMs:s=Gt}={}){if(t!=="linux")return null;let I=Promise.resolve().then(()=>n(Xt,tt.O_RDWR|tt.O_NONBLOCK|tt.O_NOFOLLOW)),S;try{if(S=await Y(I,s),!(await Y(S.stat(),s)).isCharacterDevice())throw $()}catch(m){return I.then(_=>_.close()).catch(()=>{}),(m.code==="EACCES"||m.code==="EPERM")&&e?.("permission_denied"),m.code==="ENOENT"&&e?.("no_device"),null}let y=!1,h,W;function H(){if(y=!0,!W){let m=h;W=Promise.resolve(m).catch(()=>{}).then(()=>S.close()).catch(()=>{})}return W}async function P(){try{await Y(H(),u)}catch{}}async function f(m){let{bytesWritten:_}=await S.write(m,0,m.length,null);if(_!==m.length||y)throw $();let T=Buffer.alloc(G),A=0,L;try{for(;!y;){let F=(L??G)-A;if(F<=0)throw $();let j;try{j=await S.read(T,A,F,null)}catch(E){if(!["EAGAIN","EWOULDBLOCK","EINTR"].includes(E?.code))throw $();await r(St);continue}if(y)throw $();let i=j.bytesRead;if(!Number.isSafeInteger(i)||i<0||i>F)throw $();if(i===0){await r(St);continue}if(A+=i,L===void 0&&A>=et&&(L=Qt(T)),L!==void 0&&A>L)throw $();if(A===L)return T.subarray(0,A)}throw $()}catch{throw T.fill(0),$()}}async function d(m){if(y||h||!Zt(m))throw $();let _=f(m);h=_,_.finally(()=>{h===_&&(h=void 0)}).catch(()=>{});try{return await Y(_,w)}catch{throw H(),$()}}return Object.freeze({submit:d,close:P})}async function Ct({attest:t=q,...n}={}){let e=await Jt(n);if(!e)return null;try{let r=await t(e);if(r)return r}catch{}return await e.close(),null}import{once as te}from"node:events";async function Et(t,n){let e=await t();if(!e)return"unavailable";let r="verification";try{let w=await n("challenge",e.enrollment);r="activation_failed";let u=await e.activate(w);r="verification";let s=await n("verify",u);return s.verified!==!0||!["rsa","ecc"].includes(s.algorithm)?"invalid_proof":s.algorithm}catch{return r}finally{await e.close()}}async function ee(t,n){nt.postMessage({route:t,body:n});let[e]=await te(nt,"message");if(e.failed)throw new Error("proof exchange unavailable");return e.reply}var rt,ne=()=>Ct({onUnavailable:t=>{rt=t}}),xt=await Et(process.platform==="win32"?pt:ne,ee);nt.postMessage(xt==="unavailable"&&rt?rt:xt);
