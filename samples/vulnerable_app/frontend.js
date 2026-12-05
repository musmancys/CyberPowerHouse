// INTENTIONALLY INSECURE FRONTEND JS FOR DEMO & TESTING ONLY
const GOOGLE_MAPS_KEY = "AIza_DemoInsecureKey1234567890abcdefghi";

function renderGreeting(name) {
  // DOM-XSS sink
  document.getElementById("greeting").innerHTML = "Hello " + name;
}

window.addEventListener("message", function (event) {
  // Missing event.origin check + eval
  const payload = eval("(" + event.data + ")");
  window.parent.postMessage(payload, "*");
});

function redirectUser() {
  const next = new URLSearchParams(window.location.search).get("next");
  window.location = next;
}
