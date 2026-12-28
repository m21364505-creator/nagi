const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const {WebSocketServer}=require('ws'),{DatabaseSync}=require('node:sqlite');
const db=new DatabaseSync(process.env.DB_PATH||'game.db');
db.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT UNIQUE,salt TEXT,hash TEXT,save TEXT DEFAULT '{}');
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user INTEGER,exp INTEGER)`);
const sha=s=>crypto.createHash('sha256').update(s).digest('hex');
const hashPw=(p,s)=>new Promise((ok,no)=>crypto.scrypt(p,s,64,(e,k)=>e?no(e):ok(k)));
const tries=new Map();setInterval(()=>tries.clear(),60000).unref();
const send=(res,code,obj)=>{res.writeHead(code,{'content-type':'application/json'});res.end(JSON.stringify(obj))};
const body=req=>new Promise((ok,no)=>{let d='';req.on('data',c=>{d+=c;if(d.length>5000){no(Error('big'));req.destroy()}});req.on('end',()=>{try{ok(JSON.parse(d||'{}'))}catch(e){no(e)}})});
const num=v=>Math.max(0,Math.min(1e7,Math.floor(Number(v)||0)));
function session(user){const t=crypto.randomBytes(32).toString('hex');db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(sha(t),user,Date.now()+30*864e5);return t}
async function api(req,res){
 if(req.method==='POST'&&['/api/register','/api/login'].includes(req.url)){
  const ip=req.socket.remoteAddress,n=(tries.get(ip)||0)+1;tries.set(ip,n);if(n>30)return send(res,429,{error:'slow'});
  const b=await body(req),name=String(b.name||'').trim().toLowerCase(),pw=String(b.password||'');
  if(!/^[\p{L}\p{N}_]{3,16}$/u.test(name)||pw.length<8||pw.length>100)return send(res,400,{error:'invalid'});
  let u=db.prepare('SELECT * FROM users WHERE name=?').get(name);
  if(req.url==='/api/register'){
   if(u)return send(res,409,{error:'taken'});
   const salt=crypto.randomBytes(16).toString('hex'),hash=(await hashPw(pw,salt)).toString('hex');
   let id;try{id=Number(db.prepare('INSERT INTO users(name,salt,hash) VALUES(?,?,?)').run(name,salt,hash).lastInsertRowid)}catch(e){return send(res,409,{error:'taken'})}
   return send(res,200,{token:session(id),name,save:{}})}
  if(!u||!crypto.timingSafeEqual(Buffer.from(u.hash,'hex'),await hashPw(pw,u.salt)))return send(res,401,{error:'wrong'});
  return send(res,200,{token:session(u.id),name,save:JSON.parse(u.save)})}
 const t=(req.headers.authorization||'').slice(7),s=db.prepare('SELECT user FROM sessions WHERE token=? AND exp>?').get(sha(t),Date.now());
 if(!s)return send(res,401,{error:'auth'});
 if(req.url==='/api/save'&&req.method==='GET')return send(res,200,JSON.parse(db.prepare('SELECT save FROM users WHERE id=?').get(s.user).save));
 if(req.url==='/api/save'&&req.method==='PUT'){const b=await body(req),own=[...new Set([0,...[].concat(b.own||[]).map(num).filter(i=>i<4)])];
  db.prepare('UPDATE users SET save=? WHERE id=?').run(JSON.stringify({coins:num(b.coins),own,sel:own.includes(b.sel)?b.sel:0,wins:num(b.wins),total:num(b.total)}),s.user);return send(res,200,{ok:true})}
 send(res,404,{error:'none'})}
const pub=path.join(__dirname,'public'),types={'/':['index.html','text/html'],'/net.js':['net.js','text/javascript']};
const server=http.createServer((req,res)=>{
 if(req.url.startsWith('/api/'))return api(req,res).catch(()=>send(res,400,{error:'bad'}));
 const f=types[req.url.split('?')[0]];if(!f){res.writeHead(404);return res.end()}
 res.writeHead(200,{'content-type':f[1]+'; charset=utf-8'});fs.createReadStream(path.join(pub,f[0])).pipe(res)});
const rooms=new Map(),wss=new WebSocketServer({server,maxPayload:16384});
wss.on('connection',(ws,req)=>{
 const name=new URL(req.url,'http://x').searchParams.get('room')||'';
 if(!/^(lobby|g-[a-z0-9]{1,20})$/.test(name))return ws.close();
 const room=rooms.get(name)||{peers:new Map(),start:null};rooms.set(name,room);
 if(room.peers.size>=(name==='lobby'?100:16))return ws.close(1013);
 const id=crypto.randomUUID();room.peers.set(id,{ws,s:{}});
 const age=()=>{const playing=[...room.peers.values()].filter(p=>p.s.p).length;if(playing<2)room.start=null;else room.start??=Date.now();return room.start?(Date.now()-room.start)/1000:0};
 const cast=m=>{m.age=age();const d=JSON.stringify(m);for(const p of room.peers.values())if(p.ws.readyState===1)p.ws.send(d)};
 ws.send(JSON.stringify({t:'hi',id,peers:[...room.peers].map(([k,p])=>[k,p.s])}));cast({t:'p',id,s:{}});
 ws.on('message',d=>{try{const s=JSON.parse(d);if(!s||typeof s!=='object'||Array.isArray(s))return;Object.assign(room.peers.get(id).s,s);cast({t:'p',id,s})}catch(e){}});
 ws.on('error',()=>{});
 ws.on('close',()=>{room.peers.delete(id);cast({t:'x',id});if(!room.peers.size)rooms.delete(name)})});
server.listen(process.env.PORT||3000,()=>console.log('http://localhost:'+(process.env.PORT||3000)));
