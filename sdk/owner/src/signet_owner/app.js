const loginStatus = document.querySelector("#login-status");
if (loginStatus && window.location.hash.length > 1) {
    const token = window.location.hash.slice(1);
    window.history.replaceState(null, "", "/login");
    fetch("/login", {method: "POST", body: new URLSearchParams({login: token})}).then((response) => {
        if (response.ok) {
            window.location.replace("/wallet");
        } else {
            loginStatus.textContent = "This sign-in link has expired. Restart the companion for a new link.";
        }
    }).catch(() => {
        loginStatus.textContent = "The companion did not respond.";
    });
}

const liveStatus = document.querySelector("[data-live]");
const liveContent = document.querySelector("#live-content");
if (liveStatus && liveContent) {
    const source = new EventSource("/events");
    let editing = false;
    let generation = 0;
    liveContent.addEventListener("input", () => { editing = true; });

    const suggestRefresh = () => {
        const refresh = document.createElement("a");
        refresh.href = window.location.pathname;
        refresh.textContent = "Refresh this view";
        liveStatus.replaceChildren("Wallet activity changed. ", refresh);
    };

    let refreshing = false;
    async function refresh() {
        const current = ++generation;
        refreshing = true;
        try {
            const response = await fetch(window.location.href);
            if (response.redirected && new URL(response.url).pathname === "/login") {
                window.location.replace("/login");
                return;
            }
            const document = new DOMParser().parseFromString(await response.text(), "text/html");
            const snapshot = document.querySelector("#live-content");
            if (current === generation && response.ok && snapshot) {
                if (editing || liveContent.querySelector("details[open]")) {
                    // Preserve edits and evidence, but withdraw invalidated consent actions.
                    const forms = 'form[action="/actions/approve"], form[action="/actions/narrow"]';
                    const currentTasks = new Set(Array.from(snapshot.querySelectorAll(forms),
                        form => form.elements.namedItem("identifier").value));
                    for (const form of liveContent.querySelectorAll(forms)) {
                        if (!currentTasks.has(form.elements.namedItem("identifier").value))
                            form.replaceWith("Approval no longer available. Refresh to review the current state.");
                    }
                    suggestRefresh();
                    return;
                }
                if (liveContent.innerHTML !== snapshot.innerHTML) {
                    liveContent.replaceChildren(...snapshot.childNodes);
                }
                liveStatus.textContent = "Listening for wallet activity.";
            }
        } catch {
            liveStatus.textContent = "Waiting for wallet activity.";
        } finally {
            if (current === generation) refreshing = false;
        }
    }
    source.addEventListener("refresh", refresh);

    // A denied invocation adds an audit record without producing a task event.
    const auditTimer = liveStatus.dataset.live === "audit" ? window.setInterval(() => {
        if (!document.hidden && !refreshing) refresh();
    }, 5000) : undefined;

    source.onerror = () => {
        liveStatus.textContent = "Waiting for the wallet event stream.";
    };
    window.addEventListener("pagehide", () => {
        window.clearInterval(auditTimer);
        source.close();
    }, {once: true});
}

const packFile = document.querySelector("#pack-file");
const bundle = document.querySelector('textarea[name="bundle"]');
if (packFile && bundle) {
    packFile.addEventListener("change", async () => {
        const file = packFile.files?.[0];
        packFile.setCustomValidity("");
        if (!file) {
            return;
        }
        if (file.size > 1024 * 1024) {
            packFile.setCustomValidity("Choose a JSON bundle of 1 MiB or smaller.");
        } else {
            try {
                bundle.value = await file.text();
            } catch {
                packFile.setCustomValidity("Could not read the bundle file.");
            }
        }
        packFile.reportValidity();
    });
}

// Leave credentials in the original form. Only a challenge goes to the signer.
document.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-prepare-owner]");
    if (!button) return;
    const form = button.form;
    const output = form.querySelector("[data-owner-challenge]");
    if (!form.reportValidity()) return;
    button.disabled = true;
    form.elements.owner_proof.value = "";
    output.textContent = "Preparing…";
    try {
        const body = new URLSearchParams(new FormData(form));
        body.set("prepare_owner", "1");
        const response = await fetch(form.action, {method: "POST", body, redirect: "error"});
        if (!response.ok) throw new Error();
        output.textContent = JSON.stringify(await response.json());
    } catch {
        output.textContent = "Could not prepare this change. Check wallet protection and refresh the review.";
    } finally {
        button.disabled = false;
    }
});
