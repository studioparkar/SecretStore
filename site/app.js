// SecretStore site: waitlist form, copy buttons, hero terminal playback. No analytics.
(function () {
  "use strict";

  // Public Plunk key. It can only track events; it cannot read contacts or send email.
  var PLUNK_URL = "https://next-api.useplunk.com/v1/track";
  var PLUNK_PUBLIC_KEY = "pk_e000652b6c52cfb14c1fb49eadd52f5022b8e768268439fce9d7e4e07944864a";
  var EMAIL_PATTERN = /^[^\s@]+@[^\s@.]+(\.[^\s@.]+)+$/;
  var TIMEOUT_MS = 15000;

  function setStatus(form, state, message) {
    var status = form.querySelector(".form-status");
    status.dataset.state = state;
    status.textContent = message;
  }

  function setBusy(form, busy) {
    var button = form.querySelector("button[type=submit]");
    var input = form.querySelector("input[type=email]");
    if (!button.dataset.label) button.dataset.label = button.textContent;
    button.disabled = busy;
    input.readOnly = busy;
    form.setAttribute("aria-busy", busy ? "true" : "false");
    button.textContent = busy ? "Joining\u2026" : button.dataset.label;
  }

  function errorForStatus(code) {
    if (code === 429) return "Too many sign-ups right now. Wait a minute, then try again.";
    if (code >= 500) return "The waitlist service is having trouble (error " + code + "). Try again in a few minutes.";
    return "The waitlist didn\u2019t accept that sign-up (error " + code + "). Check the address and try again.";
  }

  function onSubmit(event) {
    event.preventDefault();
    var form = event.currentTarget;
    if (form.getAttribute("aria-busy") === "true") return;

    var input = form.querySelector("input[type=email]");
    var honeypot = form.querySelector("input[name=company]");
    var email = input.value.trim();

    // Bots fill the hidden field. Pretend it worked and send nothing.
    if (honeypot && honeypot.value) {
      setStatus(form, "success", "Check your inbox to confirm your email.");
      form.reset();
      return;
    }

    if (!email || email.length > 254 || !EMAIL_PATTERN.test(email)) {
      input.setAttribute("aria-invalid", "true");
      setStatus(form, "error", "Enter a valid email address, like you@example.com.");
      input.focus();
      return;
    }
    input.removeAttribute("aria-invalid");

    setBusy(form, true);
    setStatus(form, "pending", "Joining the waitlist\u2026");
    var controller = new AbortController();
    var timer = setTimeout(function () { controller.abort(); }, TIMEOUT_MS);

    fetch(PLUNK_URL, {
      method: "POST",
      headers: {
        Authorization: "Bearer " + PLUNK_PUBLIC_KEY,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        email: email,
        event: "secretstore.waitlist",
        subscribed: false,
        data: { source: "landing" }
      }),
      signal: controller.signal
    })
      .then(function (response) {
        if (response.ok) {
          form.reset();
          setStatus(form, "success", "Check your inbox to confirm your email.");
        } else {
          setStatus(form, "error", errorForStatus(response.status));
        }
      })
      .catch(function (error) {
        var timedOut = error && error.name === "AbortError";
        setStatus(
          form,
          "error",
          timedOut
            ? "The waitlist took too long to answer. Check your connection and try again."
            : "Couldn\u2019t reach the waitlist. Check your connection and try again."
        );
      })
      .then(function () {
        clearTimeout(timer);
        setBusy(form, false);
      });
  }

  Array.prototype.forEach.call(document.querySelectorAll("form.waitlist"), function (form) {
    form.addEventListener("submit", onSubmit);
    form.querySelector("input[type=email]").addEventListener("input", function (event) {
      if (event.target.getAttribute("aria-invalid") === "true") {
        event.target.removeAttribute("aria-invalid");
        setStatus(form, "", "");
      }
    });
  });

  // Copy buttons on the audit page.
  Array.prototype.forEach.call(document.querySelectorAll("button.copy"), function (button) {
    button.hidden = !(navigator.clipboard && window.isSecureContext);
    button.addEventListener("click", function () {
      var code = document.getElementById(button.dataset.target);
      navigator.clipboard.writeText(code.textContent).then(
        function () {
          button.dataset.copied = "";
          button.textContent = "Copied";
          setTimeout(function () {
            delete button.dataset.copied;
            button.textContent = "Copy";
          }, 1600);
        },
        function () {
          button.textContent = "Select and copy";
        }
      );
    });
  });

  // Hero terminal: number the output lines so CSS can print them in sequence.
  var terminal = document.querySelector("[data-play]");
  if (terminal && window.matchMedia("(prefers-reduced-motion: no-preference)").matches) {
    var lines = terminal.querySelectorAll(".t-out");
    Array.prototype.forEach.call(lines, function (line, index) {
      line.style.setProperty("--i", index);
      if (line.querySelector(".t-hit")) terminal.style.setProperty("--hit", index);
    });
    terminal.classList.add("js-play");
  }
})();
