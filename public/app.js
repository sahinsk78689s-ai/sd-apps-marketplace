const grid=document.querySelector("#appGrid"), count=document.querySelector("#count");
document.querySelector("#year").textContent=new Date().getFullYear();
let apps=[];
async function load(){try{const r=await fetch("/api/apps");if(!r.ok)throw new Error();apps=await r.json();render(apps)}catch{grid.innerHTML='<p class="muted">Marketplace is being set up. Please check back soon.</p>';count.textContent="0 listings"}}
function render(items){count.textContent=`${items.length} listing${items.length===1?"":"s"}`;grid.innerHTML=items.length?items.map(a=>`<article class="app-card"><div class="app-icon">↓</div><h3>${escapeHtml(a.name)}</h3><p>${escapeHtml(a.description)}</p><small>Version ${escapeHtml(a.version)} · ${(a.size/1048576).toFixed(1)} MB</small><br><a href="/app.html?id=${a.id}">View app →</a></article>`).join(""):'<p class="muted">No approved apps yet. New listings will appear here.</p>'}
function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
document.querySelector("#searchForm").addEventListener("submit",e=>{e.preventDefault();const q=document.querySelector("#search").value.toLowerCase();render(apps.filter(a=>(a.name+" "+a.description+" "+a.packageName).toLowerCase().includes(q)))});
load();