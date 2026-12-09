// This JavaScript only updates the screen. All encryption happens in Python.

const wireBox = document.getElementById("wireBox");
const handshakeBtn = document.getElementById("handshakeBtn");
const panels = {
  alice: document.getElementById("alice"),
  bob: document.getElementById("bob"),
};

function setEnabled(on) {
  for (const p of Object.values(panels)) {
    p.querySelector("input").disabled = !on;
    p.querySelector("form button").disabled = !on;
  }
}

function esc(s) {
  const d = document.createElement("div");
  d.textContent = s;
  return d.innerHTML;
}

function renderWire(data) {
  let html = "";
  if (data.log.length) {
    html += data.log.map(l => `<div class="step">${esc(l)}</div>`).join("");
  }
  if (data.messages.length) {
    html += "<hr>";
    html += data.messages.map(m => `
      <div class="pkt">
        <b>#${m.id} ${m.from === "alice" ? "Alice → Bob" : "Bob → Alice"}</b><br>
        <span class="k">IV:</span> ${m.iv}<br>
        <span class="k">AES-CBC ciphertext:</span> <span class="c">${m.cipher}</span>
      </div>`).join("");
  }
  wireBox.innerHTML = html || '<p class="hint">Press "Start secure handshake" to begin.</p>';
  wireBox.scrollTop = wireBox.scrollHeight;
}

function renderChat(who, messages) {
  const box = panels[who].querySelector(".messages");
  box.innerHTML = messages.map(m => {
    const mine = m.from === who;
    const text = who === "alice" ? m.alice_sees : m.bob_sees;
    return `<div class="bubble ${mine ? "me" : "them"}">${esc(text)}</div>`;
  }).join("");
  box.scrollTop = box.scrollHeight;
}

let lastCount = -1;
async function refresh() {
  const res = await fetch("/api/state");
  const data = await res.json();
  setEnabled(data.ready);
  if (data.messages.length !== lastCount || data.log.length) {
    renderWire(data);
    renderChat("alice", data.messages);
    renderChat("bob", data.messages);
    lastCount = data.messages.length;
  }
}

handshakeBtn.addEventListener("click", async () => {
  handshakeBtn.disabled = true;
  handshakeBtn.textContent = "Generating RSA keys...";
  await fetch("/api/handshake", { method: "POST" });
  handshakeBtn.disabled = false;
  handshakeBtn.textContent = "Restart handshake";
  lastCount = -1;
  refresh();
});

for (const [who, panel] of Object.entries(panels)) {
  panel.querySelector("form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = panel.querySelector("input");
    const text = input.value.trim();
    if (!text) return;
    input.value = "";
    await fetch("/api/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sender: who, text }),
    });
    lastCount = -1;
    refresh();
  });
}

refresh();
