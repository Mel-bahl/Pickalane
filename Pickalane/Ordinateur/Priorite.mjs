// Priorité • app personnelle locale. Node.js 22+ sans dépendances.
// Le profil local conserve les inscriptions et les préférences. Les jetons restent en mémoire.
import { createServer } from 'node:http';
import { createHash, createPublicKey, randomBytes, randomUUID, verify } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync, renameSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { setTimeout as wait } from 'node:timers/promises';

const course = readFileSync(new URL('./Cours.html', import.meta.url), 'utf8');
const html = readFileSync(new URL('./Priorite.html', import.meta.url), 'utf8');
if (Number(process.versions.node.split('.')[0]) < 22) {
  console.error('Installez Node.js 22 ou une version plus récente depuis https://nodejs.org/fr');
  process.exit(1);
}
const random = () => randomBytes(32).toString('base64url');
const permit = random(), issuer = 'https://auth.openai.com', resource = 'https://api.openai.com/v1';
const direct = 'chatgpt.tokens.use.direct', register = 'dynamic_agent_client';
const folder = join(homedir(), '.priorite','france'), file = join(folder, 'comptes.json');
mkdirSync(folder, {recursive:true, mode:0o700});
let prefs;
function save(){
  const tmp = file + '.' + randomUUID();
  writeFileSync(tmp, JSON.stringify(prefs), {flag:'wx',mode:0o600});
  renameSync(tmp, file);
}
try {
  prefs = JSON.parse(readFileSync(file, 'utf8'));
  if (!prefs.host || !Array.isArray(prefs.accounts)) throw Error('Profil local illisible.');
} catch(e) {
  if(e.code !== 'ENOENT') throw e;
  prefs = {host:'urn:uuid:' + randomUUID(),accounts:[]};
  save();
}
let origin, pending, session, statusMessage = '', working = false, signingOut = false;
class AppError extends Error {
  constructor(message, status=400, code='local', requestId='') {
    super(message); Object.assign(this,{status,code,requestId});
  }
}
function check(ok,msg='Réponse de connexion invalide. Recommencez depuis le jeu.'){
  if(!ok) throw new AppError(msg);
}
const problems = {
  subscription_sharing_usage_limit_exceeded:'Limite atteinte. Vérifiez votre utilisation dans les réglages de ChatGPT avant de réessayer.',
  subscription_sharing_usage_unavailable:'ChatGPT ne peut pas vérifier votre forfait pour le moment. Réessayez plus tard.',
  subscription_sharing_user_not_eligible:'Ce compte ou cet espace de travail ne permet pas d’utiliser le forfait ChatGPT dans cette application.',
  subscription_sharing_unsupported_capability:'Cette opération est indisponible pour le modèle choisi. Essayez un autre modèle.',
  chatpass_v2_scope_not_authorized:'L’autorisation d’utiliser le forfait manque. Vérifiez vos accès dans ChatGPT.',
  invalid_client:'Inscription non reconnue. Ajoutez de nouveau votre compte.',
  access_denied:'Connexion annulée ou refusée.',
  invalid_grant:'Autorisation expirée. Relancez la connexion.'
};
function upstream(response,data) {
  const err = data?.error ?? data;
  const code = (typeof err==='string' ? err : err?.code || err?.type) || 'openai';
  const status = response.ok ? 502 : response.status;
  const message = problems[code] || ({
    400:'Demande refusée. Vérifiez le modèle ou raccourcissez la question.',
    401:'Session refusée. Reconnectez-vous à ChatGPT.',
    403:'Accès refusé. Vérifiez les autorisations du compte et de l’espace de travail.',
    429:'Trop de demandes. Patientez et vérifiez votre utilisation dans ChatGPT.'
  })[status] || 'Service momentanément indisponible. Réessayez plus tard.';
  return new AppError(message,status,code,response.headers.get('x-request-id')||'');
}
function failure(e){
  if(e instanceof AppError) return {error:e.message,code:e.code,reference:e.requestId,status:e.status};
  return {error:e.name==='TimeoutError'?'Le délai est écoulé. Vérifiez la connexion.':'Connexion interrompue. Vérifiez votre accès Internet.',status:502};
}
async function request(url,options={},timeout=18000) {
  const signal = AbortSignal.timeout(timeout);
  const r = await fetch(url,{...options,redirect:'error',signal:options.signal?AbortSignal.any([options.signal,signal]):signal});
  if(!r.ok) throw upstream(r,await r.json().catch(()=>({})));
  return r;
}
const postForm=(url,data)=>request(url,{method:'POST',body:new URLSearchParams(data)},12500);
const tokens=async data=>(await postForm(issuer+'/api/accounts/oauth/token',{...data,resource})).json();
async function discovery(){
  const config = await (await request(issuer+'/.well-known/openid-configuration')).json();
  check(config.issuer===issuer);
  return config;
}
function trusted(url) {
  const endpoint=new URL(url);
  check(endpoint.origin===issuer && !endpoint.username && !endpoint.password);
  return endpoint;
}
async function verifyIdentity(token, attempt, client){
  const parts=String(token).split('.');
  check(parts.length===3 && parts.every(p=>/^[\w-]+$/.test(p)));
  const decode=s=>JSON.parse(Buffer.from(s,'base64url').toString('utf8'));
  const header=decode(parts[0]);
  check(header.alg==='RS256' && typeof header.kid==='string' && !header.crit);
  const config = await discovery();
  const keys=(await (await request(trusted(config.jwks_uri))).json()).keys;
  const key=keys.find(k=>k.kid===header.kid && k.kty==='RSA' && (!k.use || k.use==='sig') && (!k.alg || k.alg==='RS256'));
  check(key && verify('RSA-SHA256',Buffer.from(parts[0]+'.'+parts[1]),createPublicKey({key,format:'jwk'}),Buffer.from(parts[2],'base64url')));
  const id=decode(parts[1]), now=Date.now()/1000;
  const aud=Array.isArray(id.aud)?id.aud:[id.aud];
  check(id.iss===issuer && aud.includes(client) && (!id.azp || id.azp===client) && (aud.length===1 || id.azp===client));
  check(typeof id.sub==='string' && id.sub && Number.isFinite(id.exp) && id.exp>now && Number.isFinite(id.iat) && id.iat<now+60);
  check((id.nbf==null || id.nbf<=now+30) && id.nonce===attempt.nonce);
  check(!attempt.account || attempt.account.sub===id.sub,'Ce compte est différent. Choisissez le bon profil ou ajoutez un compte.');
  return id;
}
function expirePending(){
  if(pending && Date.now()>pending.expiry){pending=null;statusMessage='Délai de connexion écoulé. Vous pouvez recommencer.'}
}
function startLogin(key){
  check(!session && !signingOut,'Déconnectez-vous avant de changer de compte.');
  const account=prefs.accounts.find(a=>a.key===key);
  check(!key || account,'Compte introuvable.');
  statusMessage='';
  const a=pending={state:random(),nonce:random(),verifier:random(),expiry:Date.now()+600000,account,
    redirect:origin+'/auth/callback'};
  const params=new URLSearchParams({
    response_type:'code',client_id:account?.client || register,
    ...(account ? {...(account.email?{login_hint:account.email}:{}),...(account.needsConsent?{prompt:'consent'}:{})} : {agent_name_hint:'Priorité'}),
    ext_agent_host_id:prefs.host,redirect_uri:a.redirect,resource,
    scope:'openid profile email offline_access resource.invoke '+direct,state:a.state,nonce:a.nonce,
    code_challenge_method:'S256',code_challenge:createHash('sha256').update(a.verifier).digest('base64url')
  });
  return {url:issuer+'/api/accounts/authorize?'+params};
}
function credentials(data,prior){
  check(typeof data.access_token==='string' && data.access_token && Number(data.expires_in)>0);
  check(!data.token_type || data.token_type.toLowerCase()==='bearer');
  const scopes=typeof data.scope==='string'?data.scope.split(/\s+/):prior?.scopes||[];
  return {access:data.access_token,refresh:data.refresh_token||prior?.refresh,
    expires:Date.now()+Number(data.expires_in)*1000,scopes};
}
async function finishLogin(q){
  expirePending();
  const a=pending;
  check(a && !a.used && q.get('state')===a.state && q.getAll('state').length===1,'Lien expiré ou inconnu. Relancez la connexion depuis le jeu.');
  a.used=true;
  try {
    check(!q.has('error'),q.get('error')==='access_denied'?problems.access_denied:'Connexion non aboutie. Vérifiez les autorisations dans ChatGPT.');
    const code=q.get('code'),client=q.get('client_id')??a.account?.client;
    check(client && client!==register && code && q.getAll('code').length===1 && q.getAll('client_id').length<=1);
    check(!a.account || a.account.client===client);
    const data=await tokens({grant_type:'authorization_code',code,client_id:client,code_verifier:a.verifier,redirect_uri:a.redirect});
    const id=await verifyIdentity(data.id_token,a,client);
    check(pending===a && a.expiry>Date.now());
    let account=prefs.accounts.find(p=>p.client===client);
    check(!account || account.sub===id.sub);
    const cred=credentials(data);
    if(!account){
      account={key:randomUUID(),client,sub:id.sub};
      prefs.accounts.push(account);
    }
    if(typeof id.email==='string') account.email=id.email;
    account.needsConsent=!cred.scopes.includes(direct);
    prefs.last=account.key;
    save();
    if(account.needsConsent) throw new AppError('Ce compte est reconnu. Autorisez l’utilisation du forfait ChatGPT pour activer le chat.');
    session={account,...cred,key:random(),models:[],limited:false,stop:new AbortController()};
    statusMessage='';
  } catch(e) {
    if(pending===a) statusMessage=failure(e).error;
    throw e;
  } finally {if(pending===a) pending=null}
}
function detach(s){
  if(s && s===session){session=null;s.stop.abort()}
}
async function refresh(s){
  if(s.expires>Date.now()+60000) return;
  if(!s.refresh){detach(s);throw new AppError('Session expirée. Reconnectez-vous à ChatGPT.',401)}
  if(!s.renewal) s.renewal=(async()=>{
    try {
      const updated=credentials(await tokens({grant_type:'refresh_token',client_id:s.account.client,refresh_token:s.refresh}),s);
      if(!updated.scopes.includes(direct)){
        detach(s);s.account.needsConsent=true;save();throw new AppError('L’utilisation du forfait doit être autorisée à nouveau.',401);
      }
      Object.assign(s,updated);
    } catch(e) {
      if(['invalid_grant','invalid_refresh_token','token_expired','refresh_token_expired','refresh_token_invalidated','refresh_token_reused','invalid_client'].includes(e.code)){
        detach(s);throw new AppError('Session expirée. Reconnectez-vous à ChatGPT.',401,e.code);
      }
      throw e;
    } finally {s.renewal=null}
  })();
  await s.renewal;
}
async function disconnect(){
  const s=session;
  pending=null;statusMessage='';
  if(!s) return {};
  signingOut=true;
  detach(s);
  try{
    if(s.renewal) await s.renewal.catch(()=>{});
    if(!s.refresh) return {};
    for(let i=0;i<2;i++){
      try {
        const url=trusted((await discovery()).revocation_endpoint);
        const r=await postForm(url,{client_id:s.account.client,token:s.refresh,token_type_hint:'refresh_token'});
        if(r.status===200) return {};
      } catch(e){if(e.status<500) break}
      if(!i) await wait(600);
    }
    statusMessage='Déconnexion locale effectuée. Révocation non confirmée. Vérifiez les applications connectées dans ChatGPT.';
    return {warning:statusMessage};
  } finally {signingOut=false}
}
function state(){
  expirePending();
  return {accounts:prefs.accounts.map((a,i)=>({key:a.key,label:(a.email||'Compte ChatGPT')+' · '+(i+1)})),
    last:prefs.last,account:session?.account.key,session:session?.key,
    welcome:!!session&&!session.account.welcomed,waiting:!!pending,notice:statusMessage,limited:!!session?.limited};
}
async function call(s,path,options={},ms=25000){
  await refresh(s);
  check(session===s,'Compte déconnecté.');
  return request(resource+path,{...options,headers:{Authorization:'Bearer '+s.access,...options.headers},
    signal:options.signal ? AbortSignal.any([s.stop.signal,options.signal]) : s.stop.signal},ms);
}
async function listModels(s){
  const data=await (await call(s,'/models')).json();
  const models=data.models.filter(m=>m.visibility==='list' && typeof m.slug==='string' && m.slug)
    .map(m=>({slug:m.slug,name:m.display_name || m.slug}));
  check(models.length,'Aucun modèle disponible pour ce compte.');
  s.models=models;s.limited=false;
  return {models};
}

const coach = [
  'Tu accompagnes un élève du code de la route en France dans le jeu Priorité. L’élève conduit la voiture bleue.',
  'Réponds uniquement à la vraie question du dernier message. Réponds en français, sauf demande explicite, en 2 à 5 phrases courtes, sans introduction ni Markdown.',
  'Les données du jeu décrivent la situation, pas une demande de résoudre l’exercice. Distingue son état de départ de l’instant affiché. Les distances du dessin sont illustratives.',
  'Raisonne à partir des usagers et des panneaux concernés. Pour une hypothèse, distingue bien ce qui change. Si un détail indispensable manque, demande une précision.',
  'Ne révèle pas la solution du quiz ou de l’exercice à moins que l’élève le demande ou que la correction soit visible. Pour un indice, aide à observer sans dévoiler la réponse.',
  'Pour une règle, cite seulement un article pertinent et sûr. Les références du jeu sont des repères. Tu ne consultes pas Internet en direct. Ne prétends pas avoir vérifié un texte et signale les incertitudes.',
  'Les messages précédents concernent cette même décision mais le choix, le panneau sélectionné et la position des usagers ont pu changer.'
].join(' ');
function buildInput(d) {
  check(typeof d.question==='string' && d.question.trim() && d.question.length<=2400,'Écrivez votre question.');
  const context=JSON.stringify(d.context);
  check(d.context && typeof d.context.titre==='string' && context.length<9000,'Contexte de jeu manquant.');
  check(Array.isArray(d.history) && d.history.length<=6);
  const input=[];
  for(const entry of d.history){
    check(typeof entry.q==='string' && typeof entry.a==='string' && entry.q.length<=2400 && entry.a.length<=3200);
    input.push({role:'user',content:entry.q},{role:'assistant',content:entry.a});
  }
  input.push({role:'user',content:d.question});
  return {model:d.model,store:false,stream:true,instructions:coach+'\nDonnées de la décision actuelle\n'+context,input};
}
async function readEvents(response,emit) {
  // Les fragments UTF-8 et les événements SSE peuvent être répartis sur plusieurs paquets.
  const decoder=new TextDecoder();
  let buffer='',rows=[],output='';
  function consume(){
    const payload=rows.join('\n'); rows=[];
    if(!payload || payload==='[DONE]') return false;
    const event=JSON.parse(payload);
    if(event.type==='response.output_text.delta' || event.type==='response.refusal.delta'){
      if(typeof event.delta==='string'){output+=event.delta;emit({text:event.delta})}
    }else if(event.type==='response.completed'){
      if(!output){
        const full=event.response?.output?.flatMap(m=>m.content||[]).map(part=>part.text||part.refusal||'').join('') || '';
        if(full){output=full;emit({text:full})}
      }
      check(output.trim(),'Le modèle n’a produit aucun texte. Choisissez un autre modèle.');
      return true;
    }else if(event.type==='error' || event.type==='response.failed'){
      throw upstream(response,event.response||event);
    }else if(event.type==='response.incomplete'){
      throw new AppError('La réponse est incomplète. Vous pouvez reformuler votre question.',502);
    }
    return false;
  }
  for await (const chunk of response.body) {
    buffer+=decoder.decode(chunk,{stream:true});
    const lines=buffer.split('\n');buffer=lines.pop();
    for(let line of lines){
      if(line.endsWith('\r'))line=line.slice(0,-1);
      if(line.startsWith('data:'))rows.push(line.slice(5).trimStart());
      if(!line && consume())return;
    }
  }
  buffer+=decoder.decode();
  if(buffer.startsWith('data:'))rows.push(buffer.slice(5).trimStart());
  if(consume())return;
  throw new AppError('Réponse interrompue. Vérifiez votre connexion.',502);
}
async function respond(s,d,res){
  check(!s.limited,problems.subscription_sharing_usage_limit_exceeded);
  check(!working,'Une question est déjà en cours.');
  check(s.models.some(m=>m.slug===d.model),'Choisissez un modèle disponible.');
  const payload=JSON.stringify(buildInput(d));
  const stop=new AbortController();
  res.once('close',()=>stop.abort());
  working=true;
  try {
    const response=await call(s,'/responses',{method:'POST',headers:{'Content-Type':'application/json',Accept:'text/event-stream'},body:payload,signal:stop.signal},150000);
    res.writeHead(200,{'Content-Type':'application/x-ndjson; charset=utf-8'});
    const emit=data=>{if(!res.destroyed)res.write(JSON.stringify(data)+'\n')};
    await readEvents(response,emit);
    emit({done:true});res.end();
  } finally {working=false}
}
function json(res,data,status=200){
  res.writeHead(status,{'Content-Type':'application/json; charset=utf-8'});
  res.end(JSON.stringify(data));
}
async function handle(req,res) {
  const nonce=random();
  res.setHeader('Cache-Control','no-store');
  res.setHeader('Referrer-Policy',req.url==='/'?'same-origin':'no-referrer');
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('Cross-Origin-Resource-Policy','same-origin');
  res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'unsafe-inline'; font-src data:; img-src data:; connect-src 'self'; frame-src 'self'; frame-ancestors "+(req.url==='/cours'?"'self'":"'none'")+"; form-action 'none'; base-uri 'none'");
  if(req.headers.host!==origin.slice(7) || !req.url.startsWith('/')) return json(res,{},403);
  const u=new URL(req.url,origin);
  if(u.origin!==origin) return json(res,{},403);
  const page=markup=>{
    res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});
    res.end(markup.replace('<script>', '<script nonce="'+nonce+'">'));
  };
  if(req.method==='GET'){
    if(u.pathname==='/') return page(html);
    if(req.url==='/cours') return page(course);
    if(u.pathname==='/auth/callback'){
      let ok=true;
      try{await finishLogin(u.searchParams)} catch {ok=false}
      res.writeHead(303,{Location:ok?'/connexion-ok':'/connexion-annulee'});res.end();return;
    }
    if(['/connexion-ok','/connexion-annulee'].includes(u.pathname)){
      const message=u.pathname==='/connexion-ok'?'Compte connecté':'Connexion non terminée';
      return page('<!doctype html><html lang="fr"><meta charset="utf-8"><title>Priorité</title><style>body{font:18px system-ui;color:#17262a;background:#f4f7f6;margin:15vh auto;padding:24px;max-width:520px}b{color:#006748}</style><b>Priorité</b><h1>'+message+'</h1><p>Revenez dans l’onglet du jeu. Vous pouvez fermer cette fenêtre.</p><script>window.close()</script></html>');
    }
    return json(res,{},404);
  }
  if(req.method!=='POST' || req.headers.origin!==origin || req.headers['x-priorite']!==permit ||
    req.headers['content-type']!=='application/json') return json(res,{},403);
  const chunks=[];let total=0;
  for await (const buf of req) {
    total+=buf.length;
    if(total>165000)return json(res,{},413);
    chunks.push(buf);
  }
  let d;
  try{d=JSON.parse(Buffer.concat(chunks).toString());if(!d || typeof d!=='object')throw Error()}catch{return json(res,{},400)}
  switch(u.pathname){
    case '/app/status':return json(res,state());
    case '/app/login':return json(res,startLogin(d.key));
    case '/app/cancel':pending=null;statusMessage='';return json(res,{});
  }
  const s=session;
  if(!s || d.session!==s.key)throw new AppError('La session a changé. Vérifiez le compte actif.',401,'session');
  try{
    switch(u.pathname){
      case '/app/logout':return json(res,await disconnect());
      case '/app/welcome':s.account.welcomed=true;save();return json(res,{});
      case '/app/models':return json(res,await listModels(s));
      case '/app/ask':return await respond(s,d,res);
      default:return json(res,{},404);
    }
  } catch(e) {
    if(e.code==='subscription_sharing_usage_limit_exceeded')s.limited=true;
    if(e.status===401 || e.code==='subscription_sharing_invalid_user')detach(s);
    throw e;
  }
}
const server=createServer((req,res)=>handle(req,res).catch(e=>{
  if(res.destroyed || res.writableEnded) return;
  const f=failure(e);
  if(res.headersSent)res.end(JSON.stringify(f)+'\n');
  else json(res,f,f.status);
}));
server.listen(0,'127.0.0.1',()=>{
  origin='http://127.0.0.1:'+server.address().port;
  const link=origin+'/#'+permit;
  console.log('\nPriorité • Laissez cette fenêtre ouverte pendant le jeu.\nSi le jeu ne s’ouvre pas, ouvrez ce lien privé dans votre navigateur.\n\n'+link+'\n\nNe partagez pas ce lien. Pour quitter, appuyez sur Ctrl+C.\n');
  if(process.argv.includes('--no-open')) return;
  const [cmd,args]=process.platform==='win32'?['rundll32.exe',['url.dll,FileProtocolHandler',link]]:
                   process.platform==='darwin'?['open',[link]]:['xdg-open',[link]];
  const child=spawn(cmd,args,{detached:true,stdio:'ignore',shell:false});
  child.on('error',()=>console.log('Ouvrez le lien privé ci-dessus.'));child.unref();
});
function quit(){
  server.close();server.closeAllConnections();
  const timeout=setTimeout(()=>process.exit(0),10000);
  disconnect().finally(()=>{clearTimeout(timeout);process.exit(0)});
}
process.once('SIGINT',quit);
process.once('SIGTERM',quit);
