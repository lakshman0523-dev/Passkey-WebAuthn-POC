window.addEventListener('load', () => {
   registerPasskeyCrossDevice().then(result => {
     const status = document.getElementById('status');
     if (result.ok) {
       status.textContent = "✅ Registration complete!";
     } else {
       status.textContent = "❌ Registration failed: " + (result.error || result.message);
     }
   });
 });
