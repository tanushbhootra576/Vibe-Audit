// clean.js - addEventListener WITH removeEventListener
const handler = () => console.log('clicked');
document.getElementById('btn').addEventListener('click', handler);
window.addEventListener('unload', () => {
  document.getElementById('btn').removeEventListener('click', handler);
});
