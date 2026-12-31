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

const COMPARISON=/<template id="sale-strategy-comparison">([A-Za-z0-9+/=]+)<\/template>/;
const MU_CONFIG=/<!-- MU_SCENARIOS_CONFIG (\{[^\n]+\}) -->/;
const MU_SECTION=/<!-- MU_SCENARIOS_START -->[\s\S]*?<!-- MU_SCENARIOS_END -->/;
const esc=s=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
export function computeMuScenarios(cfg,p){
 const groups=cfg.fidelityGroups, w=cfg.webullShares, f=groups.reduce((sum,g)=>sum+g.shares,0);
 const total=f+w;
 if(!Number.isFinite(p)||p<=0||!groups.length||!Number.isInteger(w)||w<0||!Number.isFinite(cfg.webullBasis)||!Number.isFinite(cfg.remainingGains))throw Error('Invalid MU strategy data.');
 function lossFor(n){let basis=cfg.webullBasis,remain=n;for(const g of groups){let take=Math.min(remain,g.shares);basis+=take*g.basis/g.shares;remain-=take;}return basis-(n+w)*p;}
 return cfg.scenarios.map(s=>{
   let n=s.fidelityShares, met=true;
   if(s.target!==undefined){ n=null; for(let i=0;i<=f;i++){if(lossFor(i)>=s.target){n=i;break;}} if(n===null){n=f;met=false;} }
   if(!Number.isInteger(n)||n<0||n>f)throw Error('Invalid quantity.');
   let sold=n+w, loss=lossFor(n);return {...s,fidelity:n,webull:w,sold,retained:total-sold,loss,proceeds:sold*p,net:cfg.remainingGains-loss,met,total};
 });
}
export function renderMuComparison(html,quote,now){
 const m=html.match(MU_CONFIG); if(!m||!MU_SECTION.test(html))return html;
 const cfg=JSON.parse(m[1]), rows=computeMuScenarios(cfg,quote.price);
 const age=Math.max(0,(now-quote.time)/60000), stale=age>30;
 const srow=r=>'<tr'+(r.focus?' class="focus"':'')+'><td>'+esc(r.name)+(r.met?'':'<span class="flag">Target not reached</span>')+'</td><td>'+r.fidelity+'</td><td>'+r.webull+'</td><td><strong>'+r.sold+'</strong></td><td>'+r.retained+'</td><td>'+fmt(r.loss)+'</td><td>'+fmt(r.proceeds)+'</td><td>'+fmt(r.net)+'</td></tr>';
 const card=r=>'<article class="plan"><h3>'+esc(r.name)+'</h3><div class="big">'+r.sold+' <span>shares sold</span></div><div class="track" role="img" aria-label="'+r.sold+' sold, '+r.retained+' retained"><div class="sold" style="width:'+(100*r.sold/r.total).toFixed(2)+'%"></div><div class="retained" style="width:'+(100*r.retained/r.total).toFixed(2)+'%"></div></div><div class="legend"><span>'+r.sold+' sold</span><span>'+r.retained+' retained</span></div><dl><div><dt>Fidelity</dt><dd>'+r.fidelity+'</dd></div><div><dt>Webull</dt><dd>'+r.webull+'</dd></div><div><dt>Estimated gross loss</dt><dd>'+fmt(r.loss)+'</dd></div><div><dt>Estimated proceeds</dt><dd>'+fmt(r.proceeds)+'</dd></div></dl><p>'+esc(r.description)+(r.met?'':' <strong>Target not reached at this price.</strong>')+'</p></article>';
 const section='<!-- MU_SCENARIOS_START --><section class="quote"><div><span class="muted">Massive · MU</span><strong class="price">'+fmt(quote.price)+'</strong><p>'+esc(quote.type)+' as of '+etStamp(quote.time)+' · Checked '+etStamp(now)+'</p><p class="muted">'+(stale?'Last available quote is older than 30 minutes; market may be closed or data delayed.':'Recent quote; feed entitlement and market session determine latency.')+'</p></div><div class="target"><span>Provisional capital-gain target</span><strong>'+fmt(cfg.remainingGains)+'</strong></div></section>'+
 '<section><h2>MU sale scenarios</h2><div class="table-wrap"><table><thead><tr><th>Objective</th><th>Fidelity</th><th>Webull</th><th>Total sold</th><th>MU retained</th><th>Est. gross loss</th><th>Est. proceeds</th><th>Remaining net gain / (loss)</th></tr></thead><tbody>'+rows.map(srow).join('')+'</tbody></table></div><p class="muted">Quantities use grouped average basis estimates, assume all documented Webull MU shares are sold first and then the modeled high-basis Fidelity group before its remaining group. The true minimum may be different. Webull taxable P&amp;L is assumed to be zero; any new wash adjustment or trading changes these targets. Values are illustrative, not guaranteed deductible losses.</p></section>'+
 '<section><h2>Three main scenarios</h2><div class="plans">'+rows.filter(r=>r.focus).map(card).join('')+'</div><p class="muted">The comparison uses the original eligible-loss targets; quantities recalculate with the latest available MU quote. Confirm specific lots and accountant treatment before any trade.</p></section><!-- MU_SCENARIOS_END -->';
 return html.replace(MU_SECTION,section);
}

const INTEREST=/<template id="investment-interest-strategy">([A-Za-z0-9+/=]+)<\/template>/;
const INTEREST_SECTION=/<!-- INTEREST_START -->[\s\S]*?<!-- INTEREST_END -->/;
export function renderInterest(html,cfg,quote,now){
 if(!INTEREST_SECTION.test(html))return html;
 const rows=computeMuScenarios(cfg,quote.price), a=rows.find(r=>r.name==='Form 4952 strategy'), b=rows.find(r=>r.name==='Offset all capital gains'), c=rows.find(r=>r.name==='Partial, without Form 4952 election');
 if(!a||!b||!c)return html;
 const cell=(r,k)=>k==='net'?fmt(r.net):k==='loss'?fmt(r.loss):r[k];
 const line=(label,key)=>'<tr><th scope="row">'+label+'</th>'+[a,b].map(r=>'<td>'+cell(r,key)+'</td>').join('')+'</tr>';
 const diff=b.sold-a.sold;
 const bar=r=>'<div class="barlabel"><b>'+esc(r.name)+'</b><span>'+r.retained+' shares retained</span></div><div class="track"><div style="width:'+(100*r.retained/r.total).toFixed(2)+'%"></div></div>';
 const section='<!-- INTEREST_START --><section class="quote"><div><span>Massive · MU</span><strong>'+fmt(quote.price)+'</strong><p>'+esc(quote.type)+' as of '+etStamp(quote.time)+' · Checked '+etStamp(now)+'</p><p>'+((now-quote.time)/60000>30?'Quote older than 30 minutes; check broker price.':'Feed entitlement and session determine latency.')+'</p></div><div><span>Additional MU shares retained vs. full offset</span><strong>'+diff+'</strong><p>'+fmt(diff*quote.price)+' at this quote</p></div></section><section><h2>1. How it affects our MU sale plan</h2><div class="table-wrap"><table><thead><tr><th>Comparison</th><th>Form 4952 strategy</th><th>Full capital gains offset</th></tr></thead><tbody>'+line('Fidelity shares sold','fidelity')+line('Webull shares sold','webull')+line('Total shares sold','sold')+line('MU shares retained','retained')+line('Estimated realized losses','loss')+line('Remaining capital gain / (loss)','net')+'</tbody></table></div><div class="bars">'+bar(a)+bar(b)+'</div><p class="muted">Partial plan without election: '+c.sold+' shares. '+(!a.met||!b.met?'One or more targets are not reached at this price. ':'')+'Grouped basis estimates, not verified tax lots; actual minimum can differ. Webull taxable P&amp;L assumed zero. These are modeled gross losses, not confirmed deductible losses.</p></section><!-- INTEREST_END -->';
 return html.replace(INTEREST_SECTION,section);
}

function refreshComparison(report,quote,now){
 const m=report.match(COMPARISON);if(!m)return report;
 const html=b64(m[1]).toString('utf8'),next=renderMuComparison(html,quote,now);
 let out=next===html?report:report.replace(m[0],'<template id="sale-strategy-comparison">'+encode(next)+'</template>');
 const interest=out.match(INTEREST), cfg=html.match(MU_CONFIG);
 if(interest&&cfg){const old=b64(interest[1]).toString('utf8'),fresh=renderInterest(old,JSON.parse(cfg[1]),quote,now);out=out.replace(interest[0],'<template id="investment-interest-strategy">'+encode(fresh)+'</template>');}
 return out;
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
 return refreshComparison(report.replace(BLOCK,section),quote,now);
}
export async function main(){
 const now=new Date(),date=etDate(now),time=etClock(now);
 // Leave the year-end site frozen beginning January 1, 2027.
 if(date<'2026-12-29'||date>'2026-12-31'||((time<'06:00'||time>'22:14')&&process.env.GITHUB_EVENT_NAME!=='workflow_dispatch')){console.log('Outside the authorized update window.');return;}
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
