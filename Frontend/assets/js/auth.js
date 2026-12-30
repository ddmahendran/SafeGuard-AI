const login=document.getElementById('loginForm');
if(login) login.addEventListener('submit', async e=>{
  e.preventDefault();
  const email=document.getElementById('email').value;
  const password=document.getElementById('password').value;
  const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email,password})});
  const d=await r.json();
  if(r.ok){ location.href='dashboard.html'; } else { alert(d.error||'Login failed'); }
});
const register=document.getElementById('registerForm');
if(register) register.addEventListener('submit', async e=>{
  e.preventDefault();
  const username=document.getElementById('fullName').value;
  const email=document.getElementById('regEmail').value;
  const password=document.getElementById('regPassword').value;
  const confirm=document.getElementById('confirmPassword').value;
  if(password!==confirm){ alert('Passwords do not match.'); return; }
  const r=await fetch('/api/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username,email,password})});
  const d=await r.json();
  if(r.ok){ alert('Registered. Please login.'); location.href='index.html'; } else { alert(d.error||'Registration failed'); }
});
document.querySelectorAll('.logout-btn,#logoutBtn').forEach(b=>b.addEventListener('click', async ()=>{ await fetch('/api/logout',{method:'POST'}); location.href='index.html'; }));
