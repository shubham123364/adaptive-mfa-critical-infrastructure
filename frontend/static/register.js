"use strict";

$("regForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const msg = $("regMsg");
  const username = $("username").value.trim();
  const email = $("email").value.trim();
  const password = $("password").value;

  if (password !== $("confirm").value) return notice(msg, "The two passwords do not match.", "bad");
  if (password.length < 12) return notice(msg, "Password must be at least 12 characters.", "bad");

  $("regBtn").disabled = true;
  try {
    const r = await api("/auth/register", { method: "POST", body: JSON.stringify({ username, email, password }) });
    $("regForm").reset();
    clear(msg).className = "notice good";
    msg.append(`Account ${r.user.username} created (role: ${r.user.role}). `,
      el("a", { href: "/infrastructure-portal", text: "Sign in now" }), ".");
  } catch (e) {
    notice(msg, e.status === 429 ? "Too many registrations from this address. Try again later." : e.message, "bad");
  } finally {
    $("regBtn").disabled = false;
  }
});
