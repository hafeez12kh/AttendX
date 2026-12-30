async function getDeviceId() {
  const raw =
    navigator.userAgent +
    screen.width + screen.height +
    Intl.DateTimeFormat().resolvedOptions().timeZone;

  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(raw)
  );

  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}
