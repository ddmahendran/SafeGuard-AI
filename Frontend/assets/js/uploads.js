const input=document.getElementById('fileInput'),list=document.getElementById('fileList'),prepare=document.getElementById('prepareFiles'),msg=document.getElementById('uploadMessage');let selected=[];function render(){list.innerHTML=selected.map((f,i)=>`<div class="file-row"><span class="file-type">${f.name.split('.').pop().toUpperCase()}</span><span class="file-details"><strong>${f.name}</strong><small>${(f.size/1024).toFixed(1)} KB</small></span><button class="icon-button remove-file" data-index="${i}" aria-label="Remove file">×</button></div>`).join('');prepare.disabled=!selected.length;list.querySelectorAll('.remove-file').forEach(b=>b.onclick=()=>{selected.splice(+b.dataset.index,1);render();});}input?.addEventListener('change',()=>{selected=[...selected,...input.files];render();input.value='';});document.getElementById('dropZone')?.addEventListener('dragover',e=>{e.preventDefault();e.currentTarget.classList.add('dragging');});document.getElementById('dropZone')?.addEventListener('dragleave',e=>e.currentTarget.classList.remove('dragging'));document.getElementById('dropZone')?.addEventListener('drop',e=>{e.preventDefault();e.currentTarget.classList.remove('dragging');selected=[...selected,...e.dataTransfer.files];render();});prepare?.addEventListener('click', async ()=>{
  if(!selected.length) return;
  msg.textContent='Processing...'; msg.classList.add('visible');
  const fd=new FormData();
  selected.forEach(f=>fd.append('files', f));
  try{
    const r=await fetch('/api/upload',{method:'POST',body:fd});
    const d=await r.json();
    if(!r.ok){ msg.textContent=d.error||'Upload failed'; return; }
    let html=`<strong>Processed ${d.total_files} file(s), ${d.total_messages} messages.</strong><br>Scam: ${d.scam_detections}, Cyberbullying: ${d.cyberbullying_detections}, Failures: ${d.failures}<br>`;
    d.results.forEach(res=>{
      html+=`<div class="file-row"><strong>${res.file}</strong></div>`;
      if(res.error){ html+=`<small>${res.error}</small><br>`; return; }
      (res.messages||[]).forEach(m=>{
        html+=`<small>${m.message} — Scam: ${m.scam? 'Yes':'No'}, Cyberbullying: ${m.cyberbullying? 'Yes':'No'}</small><br>`;
      });
    });
    msg.innerHTML=html;
  }catch(e){ msg.textContent='Error: '+e.message; }
});
document.querySelectorAll('[data-upload-tab]').forEach(b=>b.addEventListener('click',()=>{document.querySelectorAll('[data-upload-tab]').forEach(x=>x.classList.remove('active'));b.classList.add('active');msg.textContent=b.dataset.uploadTab==='bulk'?'Bulk selection is enabled: choose multiple supported files.':'Select one or more screenshots or documents.';msg.classList.add('visible');}));