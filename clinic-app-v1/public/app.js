// Confirmation prompts for destructive forms (<form data-confirm="...">). No inline JS is used anywhere (strict CSP).
document.addEventListener('submit', function (e) {
  var msg = e.target && e.target.dataset && e.target.dataset.confirm;
  if (msg && !window.confirm(msg)) e.preventDefault();
});
