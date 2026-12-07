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

    source.addEventListener("refresh", async () => {
        const current = ++generation;
        if (editing) {
            suggestRefresh();
            return;
        }
        try {
            const response = await fetch(window.location.href);
            const document = new DOMParser().parseFromString(await response.text(), "text/html");
            const snapshot = document.querySelector("#live-content");
            if (current === generation && response.ok && snapshot) {
                if (editing || liveContent.querySelector("details[open]")) {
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
        }
    });

    source.onerror = () => {
        liveStatus.textContent = "Waiting for the wallet event stream.";
    };
    window.addEventListener("pagehide", () => source.close(), {once: true});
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
