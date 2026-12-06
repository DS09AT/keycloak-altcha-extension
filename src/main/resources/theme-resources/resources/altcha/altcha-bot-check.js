// SPDX-License-Identifier: Apache-2.0
/*
 * ALTCHA bot check for Keycloak login pages. The provider adds this script with the challenge, the
 * display settings and the localised texts in the URL fragment, so it needs no inline script and no
 * template change. It loads the widget from the same directory and solves the challenge in a
 * same-origin worker.
 */
(function () {
    "use strict";

    var script = document.currentScript;
    if (!script) {
        return;
    }
    var base = script.src.split("#")[0];
    var directory = base.substring(0, base.lastIndexOf("/") + 1);
    var config;
    try {
        var encoded = script.src.split("#")[1].replace(/-/g, "+").replace(/_/g, "/");
        var bytes = Uint8Array.from(atob(encoded), function (c) { return c.charCodeAt(0); });
        config = JSON.parse(new TextDecoder().decode(bytes));
    } catch (e) {
        return;
    }
    var visible = config.display !== "invisible";
    var text = config.text;
    var workers = {
        "PBKDF2/SHA-256": "pbkdf2.js",
        "PBKDF2/SHA-384": "pbkdf2.js",
        "PBKDF2/SHA-512": "pbkdf2.js",
        "ARGON2ID": "argon2id.js"
    };

    function element(tag, attributes, content) {
        var node = document.createElement(tag);
        Object.keys(attributes).forEach(function (name) {
            node.setAttribute(name, attributes[name]);
        });
        if (content) {
            node.textContent = content;
        }
        return node;
    }

    var entities = { "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" };

    function escapeHtml(value) {
        return String(value).replace(/[&<>"']/g, function (c) { return entities[c]; });
    }

    // The widget renders its footer as HTML. The realm-provided texts are escaped for element and attribute
    // context, and the link goes in through a replacer function so that no $-pattern in them is expanded.
    function widgetStrings() {
        var link = "<a href=\"https://altcha.org/\" target=\"_blank\" rel=\"noopener\" aria-label=\""
            + escapeHtml(text.altchaLinkLabel) + "\">ALTCHA</a>";
        return {
            label: text.altchaLabel,
            verifying: text.altchaVerifying,
            verified: text.altchaVerified,
            error: text.altchaFailed,
            expired: text.altchaExpired,
            verificationRequired: text.altchaRequired,
            waitAlert: text.altchaRequired,
            footer: escapeHtml(text.altchaFooter).replace("ALTCHA", function () { return link; }),
            ariaLinkLabel: text.altchaLinkLabel
        };
    }

    function protectedForm() {
        var slot = document.querySelector("[data-altcha-slot]");
        if (slot && slot.closest("form")) {
            return slot.closest("form");
        }
        var forms = document.querySelectorAll("form[method='post'], form[method='POST']");
        for (var i = 0; i < forms.length; i++) {
            if (!forms[i].hidden && forms[i].querySelector("[type='submit']")) {
                return forms[i];
            }
        }
        return forms[0] || null;
    }

    // Into the theme's slot, otherwise right above the submit button.
    function place(form, node) {
        var slot = form.querySelector("[data-altcha-slot]");
        if (slot) {
            slot.appendChild(node);
            return;
        }
        var anchor = form.querySelector("[type='submit']");
        while (anchor && anchor.parentElement !== form) {
            anchor = anchor.parentElement;
        }
        form.insertBefore(node, anchor);
    }

    // A step that succeeds hands over to the next step within the same request (identity-first login),
    // so the page can carry the script of both; only the last one belongs to the form on the page.
    function superseded() {
        var scripts = document.querySelectorAll("script[src*='/altcha/altcha-bot-check.js']");
        return scripts.length > 0 && scripts[scripts.length - 1] !== script;
    }

    function start() {
        if (superseded()) {
            return;
        }
        var form = protectedForm();
        if (!form) {
            return;
        }
        var payload = null;
        var pending = null;
        var widget = null;
        var status = element("p", { role: "status", "aria-live": "polite" });
        var failure = element("div", { role: "alert", hidden: "" });
        var retry = element("button", { type: "button", "class": config.buttonClass }, text.altchaRetry);

        var feedback = element("div", { "class": "altcha-bot-check" });
        var attempts = 0;
        failure.appendChild(element("p", { "class": config.errorClass }, text.altchaFailed));
        failure.appendChild(retry);
        feedback.appendChild(status);
        feedback.appendChild(failure);
        // The invisible display adds only a status line; the widget then stays outside every form, because
        // it is a form control that reports itself invalid until solved and would block forms without novalidate.
        // A visible widget reports its own errors, so the line appears there only if the widget cannot load.
        if (!visible) {
            place(form, feedback);
        }

        function showFailure() {
            if (!feedback.isConnected) {
                place(form, feedback);
            }
            status.textContent = "";
            failure.hidden = false;
        }

        function state() {
            return widget && typeof widget.getState === "function" ? widget.getState() : "unverified";
        }

        function solve() {
            if (widget && typeof widget.verify === "function" && state() !== "verifying" && state() !== "verified") {
                failure.hidden = true;
                // The floating widget shows itself only from its own submit handler, which this script pre-empts.
                if (config.display === "floating") {
                    widget.show();
                }
                widget.verify();
            }
        }

        // The passkey form posts to the same action as the main form and needs the same proof of work.
        function guards(target) {
            return target instanceof HTMLFormElement && target.method === "post" && target.action === form.action;
        }

        // The script owns the submitted field in every display, so its value never depends on how the widget
        // names or fills its own input.
        function attach(target) {
            var field = target.querySelector("input[name='altcha']");
            if (!field) {
                field = element("input", { type: "hidden", name: "altcha" });
                target.appendChild(field);
            }
            field.value = payload;
        }

        function submitPending() {
            var request = pending;
            pending = null;
            status.textContent = "";
            attach(request.form);
            var submitter = request.submitter && request.submitter.form === request.form ? request.submitter : undefined;
            request.form.requestSubmit(submitter);
        }

        retry.addEventListener("click", function () {
            failure.hidden = true;
            if (!widget) {
                loadModule();
                return;
            }
            widget.reset();
            solve();
        });

        // Capture phase: runs before the theme's own handlers mark the form as submitting.
        document.addEventListener("submit", function (event) {
            var target = event.target;
            if (!guards(target)) {
                return;
            }
            if (payload) {
                attach(target);
                return;
            }
            // An expired challenge cannot be solved again; the server answers with a fresh one.
            if (state() === "expired") {
                return;
            }
            event.preventDefault();
            pending = { form: target, submitter: event.submitter };
            if (!visible) {
                status.textContent = text.altchaVerifying;
            }
            solve();
        }, true);

        // The visible widget is a required form control. A submit before it is solved fails native validation
        // without a submit event; the form is sent as soon as the check completes instead of showing a bubble.
        form.addEventListener("invalid", function (event) {
            if (widget && widget.contains(event.target) && !payload) {
                event.preventDefault();
                pending = { form: form, submitter: null };
                solve();
            }
        }, true);

        function whenMounted(callback) {
            if (typeof widget.verify === "function") {
                callback();
                return;
            }
            widget.addEventListener("load", callback, { once: true });
        }

        // Invisible display only; the visible widget starts on its own through its auto attribute.
        function scheduleStart() {
            if (config.start === "load") {
                whenMounted(solve);
            } else if (config.start === "focus") {
                form.addEventListener("focusin", solve, { once: true });
            }
        }

        function mount() {
            Object.keys(workers).forEach(function (algorithm) {
                globalThis.$altcha.algorithms.set(algorithm, function () {
                    return new Worker(directory + workers[algorithm]);
                });
            });
            globalThis.$altcha.i18n.set("keycloak", widgetStrings());
            var attributes = {
                name: "altcha-widget",
                display: config.display,
                challenge: config.challenge,
                language: "keycloak",
                configuration: JSON.stringify({
                    humanInteractionSignature: false,
                    hideFooter: config.hideFooter === true,
                    hideLogo: config.hideFooter === true
                })
            };
            if (visible) {
                attributes.auto = { load: "onload", focus: "onfocus", submit: "onsubmit" }[config.start] || "onload";
            } else {
                attributes.hidden = "";
            }
            widget = element("altcha-widget", attributes);
            widget.addEventListener("verified", function (event) {
                payload = event.detail.payload;
                if (pending) {
                    submitPending();
                }
            });
            widget.addEventListener("statechange", function (event) {
                if (event.detail.state !== "verified") {
                    payload = null;
                }
                // A held-back submission stays pending, so a successful retry still sends it; the theme may
                // already have disabled its submit button.
                if (event.detail.state === "error") {
                    status.textContent = "";
                    failure.hidden = visible;
                }
            });
            if (visible) {
                place(form, widget);
            } else {
                document.body.appendChild(widget);
                scheduleStart();
            }
        }

        if (visible) {
            document.head.appendChild(element("link", { rel: "stylesheet", href: directory + "altcha.css" }));
            document.head.appendChild(element("link", { rel: "stylesheet", href: directory + "altcha-bot-check.css" }));
        }
        // A module that failed to load stays failed under its URL, so each retry asks for a new one.
        function loadModule() {
            attempts += 1;
            var module = element("script", {
                type: "module",
                src: directory + "altcha.min.js" + (attempts > 1 ? "?attempt=" + attempts : "")
            });
            module.addEventListener("load", mount, { once: true });
            module.addEventListener("error", function () {
                module.remove();
                showFailure();
            }, { once: true });
            document.head.appendChild(module);
        }

        loadModule();
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", start, { once: true });
    } else {
        start();
    }
})();
