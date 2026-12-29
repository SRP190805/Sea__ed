const pw = document.querySelector('[name=password]');
const confirmBox = document.querySelector('[name=confirm]');
const show = document.getElementById('show');
const gen = document.getElementById('generate');
const reveal = on => [pw, confirmBox].forEach(i => i && (i.type = on ? 'text' : 'password'));
if (show) show.onchange = () => reveal(show.checked);
if (gen) gen.onclick = () => {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%';
  const nums = crypto.getRandomValues(new Uint32Array(16));
  pw.value = confirmBox.value = Array.from(nums, n => chars[n % chars.length]).join('');
  show.checked = true;
  reveal(true);
};
