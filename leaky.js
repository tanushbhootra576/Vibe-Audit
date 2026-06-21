// leaky.js - addEventListener with no cleanup
document.getElementById('btn').addEventListener('click', () => {
  console.log('clicked');
});
