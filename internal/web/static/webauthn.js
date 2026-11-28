// certrelay's only script: security keys (WebAuthn). The server's options
// (JSON, binary as base64url) go to navigator.credentials, and the browser's
// answer goes back as JSON. Pages without security keys do not load it.
"use strict";

(function () {
  function toBuf(s) {
    let b = s.replace(/-/g, "+").replace(/_/g, "/");
    while (b.length % 4) b += "=";
    return Uint8Array.from(atob(b), (c) => c.charCodeAt(0)).buffer;
  }

  function fromBuf(buf) {
    let s = "";
    for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function post(url, body, csrf) {
    const headers = { "Content-Type": "application/json" };
    if (csrf) headers["X-CSRF-Token"] = csrf;
    const resp = await fetch(url, {
      method: "POST",
      headers,
      credentials: "same-origin",
      body: body === undefined ? "{}" : JSON.stringify(body),
    });
    let data = {};
    try {
      data = await resp.json();
    } catch (e) {
      data = { error: "HTTP " + resp.status };
    }
    if (!resp.ok) {
      const err = new Error(data.error || "HTTP " + resp.status);
      err.next = data.next;
      throw err;
    }
    return data;
  }

  function showError(err) {
    if (err.next) {
      location.assign(err.next);
      return;
    }
    let msg = err.message || String(err);
    if (err.name === "NotAllowedError") msg = "The security key was not used (cancelled, timed out, or not allowed here).";
    if (err.name === "InvalidStateError") msg = "This security key is already registered.";
    for (const p of document.querySelectorAll("[data-webauthn-error]")) {
      p.textContent = msg;
      p.hidden = false;
    }
  }

  async function signIn(btn) {
    const opts = await post(btn.dataset.begin);
    const pk = opts.publicKey;
    const cred = await navigator.credentials.get({
      publicKey: {
        ...pk,
        challenge: toBuf(pk.challenge),
        allowCredentials: (pk.allowCredentials || []).map((c) => ({ ...c, id: toBuf(c.id) })),
      },
    });
    const done = await post(btn.dataset.finish, {
      id: cred.id,
      rawId: fromBuf(cred.rawId),
      type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment || undefined,
      response: {
        authenticatorData: fromBuf(cred.response.authenticatorData),
        clientDataJSON: fromBuf(cred.response.clientDataJSON),
        signature: fromBuf(cred.response.signature),
        userHandle: cred.response.userHandle ? fromBuf(cred.response.userHandle) : undefined,
      },
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
    });
    location.assign(done.next || "/");
  }

  async function register(form) {
    const csrf = form.dataset.csrf;
    const opts = await post(form.dataset.begin, { name: form.elements.name.value, current: form.elements.current.value }, csrf);
    const pk = opts.publicKey;
    const cred = await navigator.credentials.create({
      publicKey: {
        ...pk,
        challenge: toBuf(pk.challenge),
        user: { ...pk.user, id: toBuf(pk.user.id) },
        excludeCredentials: (pk.excludeCredentials || []).map((c) => ({ ...c, id: toBuf(c.id) })),
      },
    });
    const done = await post(
      form.dataset.finish,
      {
        id: cred.id,
        rawId: fromBuf(cred.rawId),
        type: cred.type,
        authenticatorAttachment: cred.authenticatorAttachment || undefined,
        response: {
          attestationObject: fromBuf(cred.response.attestationObject),
          clientDataJSON: fromBuf(cred.response.clientDataJSON),
          transports: cred.response.getTransports ? cred.response.getTransports() : [],
        },
        clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
      },
      csrf,
    );
    location.assign(done.next || "/account");
  }

  const supported = !!(window.PublicKeyCredential && navigator.credentials);

  for (const btn of document.querySelectorAll('button[data-webauthn="login"]')) {
    if (!supported) {
      btn.disabled = true;
      showError(new Error("This browser cannot use security keys."));
      continue;
    }
    btn.addEventListener("click", () => {
      btn.disabled = true;
      signIn(btn).catch((e) => {
        btn.disabled = false;
        showError(e);
      });
    });
  }

  for (const form of document.querySelectorAll('form[data-webauthn="register"]')) {
    const btn = form.querySelector("button");
    if (!supported) {
      if (btn) btn.disabled = true;
      showError(new Error("This browser cannot use security keys."));
      continue;
    }
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      if (btn) btn.disabled = true;
      register(form).catch((e) => {
        if (btn) btn.disabled = false;
        showError(e);
      });
    });
  }
})();
