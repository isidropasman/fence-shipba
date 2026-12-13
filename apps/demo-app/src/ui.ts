import type { AppConfig } from "./app";
import { TEST_PASSWORD } from "./data";

/** Identical markup for both instances on purpose: the only visible difference is which port served it. */
export function renderHome(_config: AppConfig): string {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ledgerly</title>
<style>
:root{color-scheme:light dark;--bg:#f6f7f9;--fg:#15181d;--card:#fff;--line:#dfe3e8;--accent:#2f5bea;--muted:#667085}
@media(prefers-color-scheme:dark){:root{--bg:#101216;--fg:#e8eaee;--card:#181b21;--line:#2a2f38;--muted:#98a2b3}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg)}
header{padding:14px 20px;border-bottom:1px solid var(--line);display:flex;gap:12px;align-items:baseline}
h1{font-size:18px;margin:0}small{color:var(--muted)}main{padding:20px;max-width:880px;margin:0 auto;display:grid;gap:16px}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}
button,select{font:inherit;padding:6px 10px;border-radius:6px;border:1px solid var(--line);background:var(--card);color:var(--fg)}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}
td.num{text-align:right;font-variant-numeric:tabular-nums}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
pre{margin:0;white-space:pre-wrap;word-break:break-word;color:var(--muted)}
</style></head><body>
<header><h1>Ledgerly</h1><small>Invoicing for small teams · synthetic demo data</small></header>
<main>
<section><div class="row">
<select id="who" aria-label="Test identity">
<option>accountant@acme.test</option><option>admin@acme.test</option><option>support@acme.test</option><option>viewer@acme.test</option>
<option>accountant@globex.test</option><option>admin@globex.test</option>
</select>
<button class="primary" id="login">Sign in</button><button id="load">Invoices</button><button id="export">Export</button>
<span id="me"></span></div></section>
<section><table><thead><tr><th>Invoice</th><th>Customer</th><th>Status</th><th>Amount</th></tr></thead><tbody id="rows"></tbody></table></section>
<section><pre id="out">Sign in with a test identity.</pre></section>
</main>
<script>
let token=null;const out=document.getElementById('out');
async function call(method,path,body){const r=await fetch(path,{method,headers:{'content-type':'application/json',...(token?{authorization:'Bearer '+token}:{})},body:body?JSON.stringify(body):undefined});
let j=null;try{j=await r.json()}catch{}out.textContent=method+' '+path+' -> '+r.status;return{status:r.status,json:j}}
document.getElementById('login').onclick=async()=>{const r=await call('POST','/login',{email:document.getElementById('who').value,password:${JSON.stringify(TEST_PASSWORD)}});
if(r.status===200){token=r.json.token;document.getElementById('me').textContent=r.json.user.role+' @ '+r.json.user.tenantId}};
document.getElementById('load').onclick=async()=>{const r=await call('GET','/invoices');const rows=document.getElementById('rows');rows.textContent='';
for(const i of (r.json&&r.json.items)||[]){const tr=document.createElement('tr');for(const [v,c] of [[i.id],[i.customer],[i.status],[(i.amountCents/100).toFixed(2),'num']]){const td=document.createElement('td');td.textContent=v;if(c)td.className=c;tr.appendChild(td)}rows.appendChild(tr)}};
document.getElementById('export').onclick=async()=>{const r=await call('POST','/invoices/export',{});if(r.json&&r.json.count!==undefined)out.textContent+=' · '+r.json.count+' invoices exported'};
</script></body></html>`;
}
