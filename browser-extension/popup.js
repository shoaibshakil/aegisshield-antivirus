document.addEventListener('DOMContentLoaded', async () => {
  const pill = document.getElementById('statusPill');
  const text = document.getElementById('statusText');

  try {
    const res = await fetch('http://localhost:3000/api/ai/status');
    if (res.ok) {
      const data = await res.json();
      text.textContent = data.online ? 'Cloud AI Protection: ARMED' : 'Local Heuristic Shield: ACTIVE';
    } else {
      pill.classList.add('offline');
      text.textContent = 'Desktop App Inactive';
    }
  } catch (e) {
    pill.classList.add('offline');
    text.textContent = 'Desktop Antivirus Offline';
  }

  document.getElementById('openApp').addEventListener('click', () => {
    chrome.tabs.create({ url: 'http://localhost:3000' });
  });
});
