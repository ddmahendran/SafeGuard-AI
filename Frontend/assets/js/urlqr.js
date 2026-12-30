const checkUrl=document.getElementById('checkUrl');
const out=document.getElementById('urlResult');
checkUrl?.addEventListener('click', async ()=>{
  const v=document.getElementById('urlInput').value.trim();
  out.classList.remove('hidden');
  out.innerHTML='<span class="muted">Analyzing...</span>';
  try{
    const r=await fetch('/api/url',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:v})});
    const d=await r.json();
    if(!r.ok){ out.innerHTML='<strong>Please enter a valid HTTP or HTTPS address.</strong>'; return; }
const m = riskMeta(d);
    let html=`<strong>URL static review</strong>`;
    if(d.url){ html+=`<p class="tiny muted"><strong>URL:</strong> ${escapeHtml(d.url)}</p>`; }
    if(d.registered_domain){ html+=`<p class="tiny muted"><strong>Registered domain:</strong> ${escapeHtml(d.registered_domain)}</p>`; }
    if(m.isLocal){
      html+=`<span class="result-chip ${m.chip}">${escapeHtml(d.classification)}</span>`;
      html+=riskDetailHtml(d);
      html+=`<p class="tiny muted"><strong>This address points to your own computer and is not a publicly accessible website.</strong></p>`;
    } else {
      html+=`<span class="result-chip ${m.chip}">${escapeHtml(d.classification)}  score ${d.score}/100</span>`;
      html+=`<p class="tiny muted"><strong>Risk level:</strong> ${escapeHtml(d.classification)}</p>`;
      html+=`<p class="tiny muted"><strong>Score:</strong> ${escapeHtml(d.score)}/100</p>`;
    }
    if(d.detection_source){ html+=`<p class="tiny muted"><strong>Detection source:</strong> ${escapeHtml(d.detection_source)}</p>`; }
    if(d.reason){ html+=`<p class="tiny muted"><strong>Reason:</strong> ${escapeHtml(d.reason)}</p>`; }
    const ti = d.threat_intel;
    if(ti){
      const status = ti.matched ? 'MATCHED known phishing entry'
                    : (ti.available ? 'no match in feed' : 'feed unavailable');
      html+=`<p class="tiny muted"><strong>Threat intelligence:</strong> ${escapeHtml(status)}`
          + (ti.entry_count ? ` (${ti.entry_count} feed entries)` : '')
          + (ti.stale ? ' [cached/stale]' : '')
          + `</p>`;
    }
    html+=`<ul class="tiny muted">`;
    (d.indicators||[]).forEach(i=>{ html+=`<li>${i}</li>`; });
    html+=`</ul>`;
    if(d.suspicious_components && d.suspicious_components.length){
      html+=`<p class="tiny muted"><strong>Suspicious components:</strong></p><ul class="tiny muted">`;
      d.suspicious_components.forEach(c=>{
        html+=`<li>${escapeHtml(c.reason||'')}`;
        if(c.brand){ html+=` <span class="muted">[brand: ${escapeHtml(c.brand)}]</span>`; }
        if(c.value){ html+=` <span class="muted">[${escapeHtml(c.value)}]</span>`; }
        html+=`</li>`;
      });
      html+=`</ul>`;
    }
    if(d.recommended_action){ html+=`<p class="tiny muted"><strong>Recommended action:</strong> ${escapeHtml(d.recommended_action)}</p>`; }
    html+=`<p class="tiny muted">${d.limitation}</p>`;
    out.innerHTML=html;
  }catch(e){ out.innerHTML='<strong>Analysis failed.</strong>'; }
});

const qrInput=document.getElementById('qrInput');
const qrFileName=document.getElementById('qrFileName');
const qrLoading=document.getElementById('qrLoading');
const qrResult=document.getElementById('qrResult');
const scanQrBtn=document.getElementById('scanQr');

qrInput?.addEventListener('change',e=>{
  const f=e.target.files[0];
  if(f){ qrFileName.textContent=f.name+' selected'; }
});

scanQrBtn?.addEventListener('click', async ()=>{
  const f=qrInput?.files?.[0];
  if(!f){
    qrResult.classList.remove('hidden');
    qrResult.innerHTML='<strong>Please choose an image file first.</strong>';
    return;
  }
  const allowedTypes=['image/png','image/jpeg','image/jpg'];
  if(!allowedTypes.includes(f.type) && !/\.(png|jpe?g)$/i.test(f.name)){
    qrResult.classList.remove('hidden');
    qrResult.innerHTML='<strong>Unsupported file type. Please upload a PNG, JPG, or JPEG image.</strong>';
    return;
  }
  if(f.size===0){
    qrResult.classList.remove('hidden');
    qrResult.innerHTML='<strong>Empty file.</strong>';
    return;
  }
  if(f.size>10*1024*1024){
    qrResult.classList.remove('hidden');
    qrResult.innerHTML='<strong>File too large. Maximum upload size is 10 MB.</strong>';
    return;
  }
  qrLoading.classList.remove('hidden');
  qrResult.classList.add('hidden');
  try{
    const fd=new FormData();
    fd.append('file', f);
    const r=await fetch('/api/qr',{method:'POST',body:fd});
    const d=await r.json();
    qrLoading.classList.add('hidden');
    qrResult.classList.remove('hidden');
    if(!r.ok){
      qrResult.innerHTML=`<strong>${d.error||'QR scan failed.'}</strong>`;
      return;
    }
    const decoded=d.decoded||'';
    const isUrl=/^(https?:\/\/|www\.)/i.test(decoded) || (decoded.indexOf('://')>-1);
    let html=`<strong>Decoded QR content</strong><p>${escapeHtml(decoded)}</p>`;
    html+=`<span class="result-chip neutral">${isUrl?'URL':'Plain text'}</span>`;
    if(isUrl && d.url_inspection){
      const u=d.url_inspection;
const um = riskMeta(u);
      html+=`<p class="tiny muted" style="margin-top:8px">URL inspection (not opened):</p>`;
      if(um.isLocal){
        html+=`<span class="result-chip ${um.chip}">${escapeHtml(u.classification)}</span>`;
        html+=riskDetailHtml(u);
        html+=`<p class="tiny muted"><strong>This address points to your own computer and is not a publicly accessible website.</strong></p>`;
      } else {
        html+=`<span class="result-chip ${um.chip}">${escapeHtml(u.classification)}  score ${u.score}/100</span>`;
        html+=`<p class="tiny muted"><strong>Risk level:</strong> ${escapeHtml(u.classification)}</p>`;
        html+=`<p class="tiny muted"><strong>Score:</strong> ${escapeHtml(u.score)}/100</p>`;
      }
      if(u.detection_source){ html+=`<p class="tiny muted"><strong>Detection source:</strong> ${escapeHtml(u.detection_source)}</p>`; }
      if(u.reason){ html+=`<p class="tiny muted"><strong>Reason:</strong> ${escapeHtml(u.reason)}</p>`; }
      const ti = u.threat_intel;
      if(ti){
        const status = ti.matched ? 'MATCHED known phishing entry'
                      : (ti.available ? 'no match in feed' : 'feed unavailable');
        html+=`<p class="tiny muted"><strong>Threat intelligence:</strong> ${escapeHtml(status)}`
            + (ti.entry_count ? ` (${ti.entry_count} feed entries)` : '')
            + (ti.stale ? ' [cached/stale]' : '')
            + `</p>`;
      }
      html+=`<ul class="tiny muted">`;
      (u.indicators||[]).forEach(i=>{ html+=`<li>${i}</li>`; });
      html+=`</ul>`;
      if(u.recommended_action){ html+=`<p class="tiny muted"><strong>Recommended action:</strong> ${escapeHtml(u.recommended_action)}</p>`; }
      if(u.limitation){ html+=`<p class="tiny muted">${u.limitation}</p>`; }
    }
    qrResult.innerHTML=html;
  }catch(e){
    qrLoading.classList.add('hidden');
    qrResult.classList.remove('hidden');
    qrResult.innerHTML='<strong>QR scan failed.</strong>';
  }
});

function escapeHtml(s){
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

// Classify a backend result into a chip class + whether it is a local dev address.
// Local Development Address is intentionally NOT Low/Safe: it is its own category.
function riskMeta(d){
  var cls = String((d && d.classification) || '').toLowerCase();
  var isLocal = cls.indexOf('local development') !== -1
             || cls.indexOf('loopback') !== -1;
  var chip = 'info';
  if(cls.indexOf('critical') !== -1) chip = 'danger';
  else if(cls.indexOf('high') !== -1) chip = 'danger';
  else if(cls.indexOf('medium') !== -1) chip = 'warning';
  else if(cls.indexOf('low') !== -1) chip = 'safe';
  else chip = 'info'; // unverified / local development -> neutral, NOT safe
  return { cls: cls, isLocal: isLocal, chip: chip };
}

// Render the risk-level / score / explanation block. For local development
// addresses it shows a dedicated "Not applicable (local address)" risk level
// and an explicit explanation, and never labels them Low Risk or Safe.
function riskDetailHtml(d){
  var m = riskMeta(d);
  var html = '';
  if(m.isLocal){
    html += `<p class="tiny muted"><strong>Risk level:</strong> Not applicable (local address)</p>`;
    html += `<p class="tiny muted"><strong>Score:</strong> ${escapeHtml(d.score)}/100</p>`;
    html += `<p class="tiny muted"><strong>Explanation:</strong> Points to the user's own computer (loopback/localhost), not a public website. It is not treated as phishing.</p>`;
  } else {
    html += `<p class="tiny muted"><strong>Risk level:</strong> ${escapeHtml(d.classification)}</p>`;
    html += `<p class="tiny muted"><strong>Score:</strong> ${escapeHtml(d.score)}/100</p>`;
  }
  return html;
}