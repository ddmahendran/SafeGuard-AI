const message=document.getElementById('messageText');const count=document.getElementById('charCount');message?.addEventListener('input',()=>count.textContent=message.value.length+' characters');
document.getElementById('analyzeBtn')?.addEventListener('click', async ()=>{
  const t=message.value.trim();
  if(!t){ alert('Please enter a message first.'); return; }
  const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:t})});
  const d=await r.json();
  if(!r.ok){ alert(d.error||'Scan failed'); return; }
  document.getElementById('scamValue').textContent=(d.scam?100:0)+'%';
  document.getElementById('bullyValue').textContent=(d.cyberbullying?100:0)+'%';
  document.getElementById('scamBar').style.width=(d.scam?100:0)+'%';
  document.getElementById('bullyBar').style.width=(d.cyberbullying?100:0)+'%';
  document.getElementById('riskTitle').textContent=d.result;
  document.getElementById('riskDescription').textContent='SVM model predictions.';
  document.getElementById('emptyResult').classList.add('hidden');
  document.getElementById('analysisResult').classList.remove('hidden');
});
document.getElementById('clearScan')?.addEventListener('click',()=>{message.value='';message.dispatchEvent(new Event('input'));document.getElementById('analysisResult').classList.add('hidden');document.getElementById('emptyResult').classList.remove('hidden');});
