import fs from 'node:fs';
import {pbkdf2Sync,createDecipheriv,createCipheriv,randomBytes} from 'node:crypto';
import {pathToFileURL} from 'node:url';

const PAYLOAD=/const encrypted = (\{[^\n]+\});/;
const META=/<!-- LIVE_TAX_CONFIG (\{[^\n]+\}) -->/;
const BLOCK=/<!-- LIVE_TAX_START -->[\s\S]*?<!-- LIVE_TAX_END -->/;
const b64=x=>Buffer.from(x,'base64');
const encode=x=>Buffer.from(x).toString('base64');
const fmt=n=>new Intl.NumberFormat('en-US',{style:'currency',currency:'USD'}).format(n);
const etDate=d=>new Intl.DateTimeFormat('en-CA',{timeZone:'America/New_York',year:'numeric',month:'2-digit',day:'2-digit'}).format(d);
const etClock=d=>new Intl.DateTimeFormat('en-US',{timeZone:'America/New_York',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).format(d);
const etStamp=d=>new Intl.DateTimeFormat('en-US',{timeZone:'America/New_York',dateStyle:'medium',timeStyle:'short'}).format(d)+' ET';
function keyFor(p,user,password){return pbkdf2Sync(user+'\0'+password,b64(p.salt),p.iterations,32,'sha256');}
export function decrypt(page,user,password){
 const m=page.match(PAYLOAD);if(!m)throw Error('Missing encrypted report.');
 const p=JSON.parse(m[1]), enc=b64(p.ciphertext);
 const d=createDecipheriv('aes-256-gcm',keyFor(p,user,password),b64(p.iv));
 d.setAuthTag(enc.subarray(-16));return Buffer.concat([d.update(enc.subarray(0,-16)),d.final()]).toString('utf8');
}
export function encrypt(page,report,user,password){
 const p={salt:encode(randomBytes(32)),iv:encode(randomBytes(12)),iterations:1200000};
 const c=createCipheriv('aes-256-gcm',keyFor(p,user,password),b64(p.iv));
 p.ciphertext=encode(Buffer.concat([c.update(report,'utf8'),c.final(),c.getAuthTag()]));
 return page.replace(PAYLOAD,'const encrypted = '+JSON.stringify(p)+';');
}
export function parseQuote(t,now){
 if(!t||t.ticker!=='MU')throw Error('Snapshot ticker missing or incorrect.');
 let candidates=[{p:t.lastTrade?.p,t:t.lastTrade?.t,label:'last eligible trade'},{p:t.min?.c,t:t.min?.t,label:'latest minute aggregate close'},{p:t.prevDay?.c,t:t.prevDay?.t,label:'previous session close'}];
 for(let c of candidates){
  let ts=Number(c.t);if(ts>1e16)ts/=1e6;else if(ts>1e13)ts/=1e3;
  if(Number.isFinite(c.p)&&c.p>0&&Number.isFinite(ts)&&ts>0&&ts<=+now+60000){
   return {price:c.p,time:new Date(ts),type:c.label};
  }
 }
 throw Error('No price with verifiable timestamp in snapshot.');
}
export function render(report,quote,now){
 const match=report.match(META);if(!match||!BLOCK.test(report))throw Error('Missing encrypted scenario configuration.');
 const cfg=JSON.parse(match[1]),p=quote.price;
 const age=Math.max(0,(now-quote.time)/60000);
 const stale=age>30;
 const rows=cfg.scenarios.map(s=>{
  const proceeds=s.shares*p,loss=s.basis-proceeds;
  return '<tr><td>'+s.name+'</td><td class="num">'+s.shares+'</td><td class="num">'+fmt(proceeds)+'</td><td class="num">'+fmt(loss)+'</td><td class="num">'+fmt(loss-s.target)+'</td></tr>';
 }).join('');
 const section='<!-- LIVE_TAX_START --><h3>Latest MU price and sale-plan estimates</h3>'+
 '<p><b>MU '+fmt(p)+'</b> · '+quote.type+' as of '+etStamp(quote.time)+'. Checked '+etStamp(now)+'. '+(stale?'Last available quote; older than 30 minutes. Market may be closed or data delayed.':'Recent quote; feed entitlement and market session determine latency.')+'</p>'+
 '<div class="tbl"><table><thead><tr><th>Existing sale plan</th><th>Shares</th><th>Gross proceeds</th><th>Indicative loss (gain if negative)</th><th>Above / below target</th></tr></thead><tbody>'+rows+'</tbody></table></div>'+
 '<p>Positive target difference means the modeled gross loss exceeds the original eligible-loss target; a negative value means a shortfall. Gross estimates are not deductible-loss conclusions. The December 28 tax-lot quantities, cost basis and planning targets are held fixed. The Webull cost basis is provisional. No new trades, wash-sale checks, prices for other securities or tax return calculations are implied. Historical prices and estimates below remain for comparison. Confirm current positions and specific lots before any action.</p><!-- LIVE_TAX_END -->';
 return report.replace(BLOCK,section);
}
export async function main(){
 const now=new Date(),date=etDate(now),time=etClock(now);
 // Leave the year-end site frozen beginning January 1, 2027.
 if(date<'2026-12-29'||date>'2026-12-31'||time<'06:00'||time>'22:14'){console.log('Outside the authorized update window.');return;}
 const {MASSIVE_API_KEY:key,TAX_REPORT_USERNAME:user,TAX_REPORT_PASSWORD:password}=process.env;
 if(!key||!user||!password){console.log('Awaiting configured repository secrets.');return;}
 const page=fs.readFileSync('index.html','utf8'), report=decrypt(page,user,password);
 const response=await fetch('https://api.massive.com/v2/snapshot/locale/us/markets/stocks/tickers/MU',{headers:{Authorization:'Bearer '+key.trim().replace(/^Bearer\s+/i,'')},signal:AbortSignal.timeout(20000)});
 if(!response.ok){
  let detail='check Stocks plan entitlement and API key';
  try{
   const j=await response.json(), message=[j.error,j.message].filter(x=>typeof x==='string').join(' ').toLowerCase();
   if(/unknown api key|invalid api key|invalid key/.test(message))detail='API key not recognized';
   else if(/api key was not provided|api key is required|missing api key/.test(message))detail='API key missing';
   else if(/entitled|subscription|plan|timeframe|not authorized|not_authorized|forbidden/.test(message))detail='Stocks plan does not grant this data or timeframe';
  }catch{}
  throw Error('Massive snapshot unavailable (HTTP '+response.status+'): '+detail+'.');
 }
 const quote=parseQuote((await response.json()).ticker,now), next=render(report,quote,now);
 const out=encrypt(page,next,user,password);
 if(decrypt(out,user,password)!==next)throw Error('Encryption validation failed.');
 if(out.includes(password)||out.includes('LIVE_TAX_CONFIG'))throw Error('Plaintext safety validation failed.');
 fs.writeFileSync('index.html',out);
 console.log('Encrypted report updated and validated.');
}
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url)main().catch(e=>{console.error('Refresh failed: '+(e.message?.startsWith('Massive snapshot unavailable')?e.message:'See configuration, credentials, and data availability.'));process.exitCode=1;});
