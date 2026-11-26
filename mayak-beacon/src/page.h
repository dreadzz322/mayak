#pragma once
#include <pgmspace.h>

// Страница пульта. HMAC-SHA256 считается прямо в браузере: crypto.subtle
// недоступен на http-страницах, поэтому SHA-256 реализован вручную.
static const char PAGE_HTML[] PROGMEM = R"HTML(<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Пульт маяка</title>
<style>
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0}
header{padding:12px 14px;background:#1e293b;position:sticky;top:0;z-index:2}
h1{font-size:18px;margin:0 0 6px}
.st{display:flex;flex-wrap:wrap;gap:6px 14px;font-size:14px}
.sc span{display:inline-block;min-width:54px;padding:2px 8px;border-radius:6px;margin-right:4px;color:#fff;font-weight:600}
main{padding:12px 14px;max-width:640px;margin:auto}
section{background:#1e293b;border-radius:10px;padding:12px;margin-bottom:12px}
h2{font-size:15px;margin:0 0 8px;color:#94a3b8}
.teams{display:flex;gap:8px}
.teams label{flex:1;text-align:center;padding:10px 0;border-radius:8px;border:2px solid transparent;font-weight:700;color:#fff;opacity:.45}
.teams input{display:none}
.teams input:checked+label{opacity:1;border-color:#fff}
input[type=text]{width:100%;padding:10px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#e2e8f0;font:15px ui-monospace,monospace}
.row{display:flex;gap:8px;margin-top:8px}
button{flex:1;padding:11px;border:0;border-radius:8px;background:#3b82f6;color:#fff;font-size:15px;font-weight:600}
button:active{filter:brightness(.85)}
.reply{margin-top:8px;font:14px ui-monospace,monospace;min-height:20px;word-break:break-all}
.ok{color:#4ade80}.bad{color:#f87171}
#air{list-style:none;margin:0;padding:0;font:13px ui-monospace,monospace;max-height:50vh;overflow:auto}
#air li{padding:6px 0;border-bottom:1px solid #334155;word-break:break-all}
#air .m{color:#e2e8f0}#air .r{color:#94a3b8}#air .f{color:#64748b}
.red{background:#dc2626}.green{background:#16a34a}.blue{background:#2563eb}.white{background:#64748b}
small{color:#64748b}
</style></head><body>
<header>
<h1>Маяк <span id="own">—</span></h1>
<div class="st"><div id="rnd">раунд —</div><div id="lock"></div>
<div class="sc"><span class="red" id="s-red">0</span><span class="green" id="s-green">0</span><span class="blue" id="s-blue">0</span></div></div>
</header>
<main>
<section><h2>Ваша команда</h2>
<div class="teams">
<input type="radio" name="t" id="t-red" value="red"><label for="t-red" class="red">red</label>
<input type="radio" name="t" id="t-green" value="green"><label for="t-green" class="green">green</label>
<input type="radio" name="t" id="t-blue" value="blue"><label for="t-blue" class="blue">blue</label>
</div></section>

<section><h2>Захват паролем (раунды 1–2)</h2>
<input type="text" id="pw" placeholder="пароль или шифротекст" autocomplete="off" autocapitalize="off">
<div class="row"><button id="b-pw">Захватить</button></div>
<div class="reply" id="r-pw"></div></section>

<section><h2>Захват по ключу (раунд 3)</h2>
<input type="text" id="key" placeholder="ключ с карточки команды" autocomplete="off" autocapitalize="off">
<div class="row"><button id="b-key">Захват по ключу</button></div>
<div class="reply" id="r-key"></div></section>

<section><h2>Перебор PIN (раунд 4)</h2>
<div class="row"><input type="text" id="b-from" value="0" inputmode="numeric" autocomplete="off"><input type="text" id="b-to" value="999" inputmode="numeric" autocomplete="off"></div>
<small>Диапазон «от» и «до», от 0 до 999. Договоритесь в команде, кто какую часть берёт.</small>
<div class="row"><button id="b-brute">Начать перебор</button></div>
<div class="reply" id="r-brute"></div></section>

<section><h2>Любая команда вручную</h2>
<input type="text" id="raw" placeholder="например: CAPTURE red 4821" autocomplete="off" autocapitalize="off">
<div class="row"><button id="b-raw">Отправить</button></div>
<div class="reply" id="r-raw"></div></section>

<section><h2>Эфир <small>— всё, что слышно вокруг маяка</small></h2>
<ul id="air"></ul></section>
</main>
<script>
// ---------- SHA-256 и HMAC ----------
const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
function sha256(b){
 const l=b.length,n=((l+9+63)>>6)<<6,m=new Uint8Array(n);m.set(b);m[l]=0x80;
 const bits=l*8;m[n-4]=bits>>>24;m[n-3]=bits>>>16;m[n-2]=bits>>>8;m[n-1]=bits;
 m[n-8]=Math.floor(bits/4294967296)>>>24;m[n-7]=Math.floor(bits/4294967296)>>>16;m[n-6]=Math.floor(bits/4294967296)>>>8;m[n-5]=Math.floor(bits/4294967296);
 let h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
 const w=new Uint32Array(64),r=(x,k)=>(x>>>k)|(x<<(32-k));
 for(let o=0;o<n;o+=64){
  for(let i=0;i<16;i++)w[i]=(m[o+4*i]<<24)|(m[o+4*i+1]<<16)|(m[o+4*i+2]<<8)|m[o+4*i+3];
  for(let i=16;i<64;i++){const a=w[i-15],c=w[i-2];
   w[i]=(w[i-16]+(r(a,7)^r(a,18)^(a>>>3))+w[i-7]+(r(c,17)^r(c,19)^(c>>>10)))>>>0;}
  let [A,B,C,D,E,F,G,H]=h;
  for(let i=0;i<64;i++){
   const t1=(H+(r(E,6)^r(E,11)^r(E,25))+((E&F)^(~E&G))+K[i]+w[i])>>>0;
   const t2=((r(A,2)^r(A,13)^r(A,22))+((A&B)^(A&C)^(B&C)))>>>0;
   H=G;G=F;F=E;E=(D+t1)>>>0;D=C;C=B;B=A;A=(t1+t2)>>>0;}
  h=[A,B,C,D,E,F,G,H].map((v,i)=>(v+h[i])>>>0);}
 const out=new Uint8Array(32);h.forEach((v,i)=>{out[4*i]=v>>>24;out[4*i+1]=v>>>16;out[4*i+2]=v>>>8;out[4*i+3]=v;});return out;}
function hmac(key,msg){
 const e=new TextEncoder();let k=e.encode(key);if(k.length>64)k=sha256(k);
 const op=new Uint8Array(96),mb=e.encode(msg);
 const ipad=new Uint8Array(64+mb.length);
 for(let i=0;i<64;i++){ipad[i]=(k[i]||0)^0x36;op[i]=(k[i]||0)^0x5c;}
 ipad.set(mb,64);op.set(sha256(ipad),64);return sha256(op);}
const hex=a=>Array.from(a,x=>x.toString(16).padStart(2,'0')).join('');

// ---------- Пульт ----------
const $=id=>document.getElementById(id);
function team(){const c=document.querySelector('input[name=t]:checked');return c?c.value:null;}
try{const s=localStorage.getItem('team');if(s)$('t-'+s).checked=true;}catch(e){}
document.querySelectorAll('input[name=t]').forEach(r=>r.onchange=()=>{try{localStorage.setItem('team',r.value)}catch(e){}});
async function send(line){
 const r=await fetch('/cmd',{method:'POST',headers:{'Content-Type':'text/plain'},body:line});
 return r.text();}
function show(el,text){el.textContent=text;el.className='reply '+(/^OK/.test(text)?'ok':(/^(DENIED|ERR|LOCKED|BLOCKED)/.test(text)?'bad':''));}
function need(el){const t=team();if(!t)show(el,'Сначала выберите команду');return t;}
$('b-pw').onclick=async()=>{const el=$('r-pw'),t=need(el);if(!t)return;
 const v=$('pw').value.trim();if(!v)return show(el,'Введите пароль');
 try{show(el,await send('CAPTURE '+t+' '+v));}catch(e){show(el,'Нет связи с маяком');}};
$('b-raw').onclick=async()=>{const el=$('r-raw'),v=$('raw').value.trim();if(!v)return;
 try{show(el,await send(v));}catch(e){show(el,'Нет связи с маяком');}};
$('b-key').onclick=async()=>{const el=$('r-key'),t=need(el);if(!t)return;
 const k=$('key').value.trim();if(!k)return show(el,'Введите ключ с карточки');
 try{const n=await send('HELLO '+t);
  if(!/^NONCE /.test(n))return show(el,n);
  const sig=hex(hmac(k,n.trim())).slice(0,8);
  show(el,n+'  →  подпись '+sig+'  →  '+await send('CAPTURE '+t+' '+sig));
 }catch(e){show(el,'Нет связи с маяком');}};

// ---------- Перебор PIN (раунд 4) ----------
// Шлём не больше 4 запросов в секунду: лимит маяка 5, больше — флуд.
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
let brute=null;
function bruteStop(msg){if(brute)brute.stop=true;brute=null;$('b-brute').textContent='Начать перебор';if(msg)show($('r-brute'),msg);}
$('b-brute').onclick=async()=>{
 const el=$('r-brute');
 if(brute)return bruteStop('Остановлено');
 const t=need(el);if(!t)return;
 const a=parseInt($('b-from').value,10),b=parseInt($('b-to').value,10);
 if(!(a>=0&&b<=999&&a<=b))return show(el,'Диапазон: от 0 до 999, «от» не больше «до»');
 const job={stop:false};brute=job;$('b-brute').textContent='Стоп';
 let tries=0;
 for(let p=a;p<=b&&!job.stop;){
  const pin=String(p).padStart(3,'0');
  let r;
  try{r=await send('CAPTURE '+t+' '+pin);}catch(e){r='Нет связи с маяком';}
  if(job.stop)return;
  if(/^OK/.test(r))return bruteStop('PIN найден: '+pin+'  →  '+r);
  if(/^LOCKED/.test(r))return bruteStop('PIN подошёл: '+pin+', но маяк удержан ('+r+'). Попробуйте позже');
  if(/^ERR too many/.test(r)){show(el,'Слишком часто, жду...');await sleep(1500);continue;}
  if(/^BLOCKED/.test(r)){const m=r.match(/\d+/);show(el,'Блокировка '+(m?m[0]:5)+' с, жду...');await sleep(((m?+m[0]:5)+0.3)*1000);continue;}
  if(/^DENIED/.test(r)){
   tries++;p++;
   show(el,'Перебираю '+pin+' ('+tries+' из '+(b-a+1)+')');
   const m=r.match(/BLOCKED (\d+)/);
   await sleep(m?(+m[1]+0.3)*1000:250);continue;}
  return bruteStop(r);
 }
 if(brute===job)bruteStop('Диапазон пройден, PIN не найден (проверено '+tries+')');
};

// ---------- Состояние и эфир ----------
let last=0;
async function poll(){
 try{
  const s=await (await fetch('/state')).json();
  $('rnd').textContent=s.round?('раунд '+s.round+(s.active?'':' — пауза')):'игра не началась';
  const o=$('own');o.textContent=s.owner||'ничей';o.className=s.owner||'';
  o.style.padding='0 8px';o.style.borderRadius='6px';
  $('lock').textContent=s.lock>0?('удержание '+s.lock+' с'):'';
  ['red','green','blue'].forEach(c=>$('s-'+c).textContent=s.score[c]);
  const a=await (await fetch('/air?since='+last)).json();
  const ul=$('air');
  a.forEach(m=>{last=m.id;const li=document.createElement('li');
   const f=document.createElement('div');f.className='f';f.textContent=m.t+' с  '+m.from;
   const q=document.createElement('div');q.className='m';q.textContent='→ '+m.msg;
   const r=document.createElement('div');r.className='r';r.textContent='← '+m.reply;
   li.append(f,q,r);ul.prepend(li);});
  while(ul.children.length>60)ul.lastChild.remove();
 }catch(e){}
 setTimeout(poll,1000);}
poll();
</script></body></html>)HTML";
