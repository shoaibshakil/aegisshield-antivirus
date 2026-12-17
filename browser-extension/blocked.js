document.addEventListener('DOMContentLoaded', () => {
  const params = new URLSearchParams(window.location.search);
  const targetUrl = params.get('url') || 'Unknown Website';
  const category = params.get('category') || 'Phishing / Malware Dropper';
  const risk = params.get('risk') || 'High';
  const reason = params.get('reason') || 'This destination is flagged by AegisShield AI Phishing Shield.';

  document.getElementById('targetUrl').textContent = targetUrl;
  document.getElementById('threatCategory').textContent = category;
  document.getElementById('riskLevel').textContent = risk.toUpperCase();
  document.getElementById('threatReason').textContent = reason;

  document.getElementById('btnBack').addEventListener('click', () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.location.href = 'https://www.google.com';
    }
  });

  document.getElementById('btnConsole').addEventListener('click', () => {
    window.location.href = 'http://localhost:3000';
  });
});
