// The only script Fettle serves. Kept out of the templates so the
// Content-Security-Policy can stay at script-src 'self'.
document.addEventListener("click", function (e) {
  var t = e.target.closest("[data-print]");
  if (t) { e.preventDefault(); window.print(); }
});
