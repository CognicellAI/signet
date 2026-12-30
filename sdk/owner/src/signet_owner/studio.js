"use strict";
(() => {
    const el = id => document.getElementById(id);
    const value = id => el(id).value;
    const checked = id => el(id).checked;
    const show = (id, on) => { el(id).hidden = !on; };
    const text = (id, message) => { el(id).textContent = message; };
    const pretty = data => JSON.stringify(data, null, 2);
    const native = () => value("mode") === "Native Cedar";
    const params = new URLSearchParams(location.search);
    const binding = p => ({policy_id:p.policy_id, policy_revision:p.policy_revision});
    const key = p => p.policy_id + "@" + p.policy_revision;
    const node = (tag, message = "") => {
        const n = document.createElement(tag);
        n.textContent = message;
        return n;
    };
    function options(select, choices, initial) {
        select.replaceChildren(...choices.map(c => Array.isArray(c) ? new Option(c[1],c[0]) : new Option(c,c)));
        if (initial !== undefined && Array.from(select.options).some(o => o.value === initial)) select.value = initial;
    }
    function detail(parent, label, data) {
        const d = node("details");
        d.append(node("summary",label),node("pre",typeof data === "string" ? data : pretty(data)));
        parent.append(d);
    }
    function download(filename, content) {
        const link = node("a");
        link.href = URL.createObjectURL(new Blob([content],{type:"application/octet-stream"}));
        link.download = filename;
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    }
    function fail(message) { throw new Error(message); }
    function report(error) {
        text("problem",error.message);
        el("problem").focus();
    }
    function on(id, fn, event = "click") {
        el(id).addEventListener(event, async () => {
            text("problem","");
            try { await fn(); } catch (error) { report(error); }
        });
    }
    function exactJSON(source) {
        // JSON.parse collapses duplicate keys and rounds decimal values.
        // Inspect tokens first and let the native parser validate the syntax.
        const objects = [];
        const tokens = /"(?:\\.|[^"\\])*"\s*:?|[{}]|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
        for (const [token] of source.matchAll(tokens)) {
            if (token === "{") objects.push(new Set());
            else if (token === "}") objects.pop();
            else if (token.endsWith(":")) {
                const name = JSON.parse(token.slice(0,-1));
                if (objects.at(-1)?.has(name)) fail("Duplicate JSON property "+name);
                objects.at(-1)?.add(name);
            } else if (token[0] !== '"' && /[.eE]/.test(token)) fail("Use whole integers in JSON.");
        }
        return JSON.parse(source, (_, v) => {
            if (typeof v === "number" && !Number.isSafeInteger(v)) fail("Use exact integers within the browser’s safe range.");
            return v;
        });
    }
    async function api(method, body = {}) {
        const response = await fetch("/studio/"+method, {method:"POST", body:new URLSearchParams({
            csrf:el("studio").dataset.csrf, body:JSON.stringify(body)
        })});
        const data = exactJSON(await response.text());
        if (!response.ok) {
            // Incompatible schema updates can fail validation before a review exists.
            if (["prepare","simulate","confirm"].includes(method) && [400,409].includes(response.status)) {
                await checkDescription();
            }
            if (response.status === 409) {
                invalidate();
                detail(el("impact"),"Changed wallet · review again",data);
            }
            if (data.diagnostic) {
                const d = data.diagnostic;
                const prefix = d.byte_offset == null ? "" : new TextDecoder().decode(new TextEncoder().encode(source).slice(0,d.byte_offset));
                const location = d.byte_offset == null ? "" : "Line "+prefix.split("\n").length+", column "+(prefix.split("\n").pop().length+1)+" · ";
                text("diagnostic",location+d.message);
                fail(location+d.message);
            }
            fail(data.error || "Wallet changed. Refresh the review.");
        }
        return data;
    }
    let wallet, op, source = "", generated = "", review, generation = 0, previous, lastCases, lastGrant;
    const selected = () => wallet.policies.find(p => key(p) === value("revision"));
    const operation = () => wallet.operations.find(o => o.operation === value("operation"));

    function invalidate() {
        generation++;
        review = null;
        el("commit").disabled = true;
        el("impact").replaceChildren();
        text("diagnostic","");
        if (el("outcomes").childElementCount) {
            el("outcomes").dataset.stale = "true";
            for (const button of el("outcomes").querySelectorAll("button")) button.disabled = true;
        }
    }
    el("studio").addEventListener("input",event => {
        if (!event.target.dataset.consent && !["confirmation","mode","completion"].includes(event.target.id)) invalidate();
    });
    function number(raw, title) {
        if (!/^[0-9]+$/.test(raw) || !Number.isSafeInteger(Number(raw))) fail("Enter an exact positive integer for "+title);
        return Number(raw);
    }
    function field(parent,name,spec,required,initial) {
        const label = node("label",(spec.title || name)+(required ? " *" : " (optional)"));
        const choices = spec.enum || (spec.type === "boolean" ? [true,false] : null);
        const control = node(choices ? "select" : ["object","array"].includes(spec.type) ? "textarea" : "input");
        if (choices) options(control,["",...choices.map(String)]);
        else if (spec.type === "integer") {
            control.type = "number";
            if (spec.minimum != null) control.min = spec.minimum;
            if (spec.maximum != null) control.max = spec.maximum;
        }
        control.required = required;
        control.dataset.name = name;
        if (initial != null) control.value = typeof initial === "object" ? pretty(initial) : String(initial);
        label.append(control);
        parent.append(label);
        return control;
    }
    function renderFields(id,schema,initial={}) {
        el(id).replaceChildren();
        for (const [name,spec] of Object.entries(schema.properties || {}))
            field(el(id),name,spec,schema.required?.includes(name),initial?.[name]);
    }
    function readFields(id,schema) {
        const result = Object.create(null);
        for (const c of el(id).querySelectorAll("[data-name]")) {
            if (!c.reportValidity()) fail("Check "+c.dataset.name);
            if (!c.value) continue;
            const name = c.dataset.name;
            result[name] = schema.properties[name].type === "string" ? c.value : exactJSON(c.value);
        }
        return result;
    }
    const targetValue = name => Array.from(el("target").querySelectorAll("[data-name]")).find(c => c.dataset.name === name)?.value;
    function money() {
        const m = op.money;
        return m?.selector ? m.units[targetValue(m.selector)] : m;
    }
    function callerChoices(target) {
        return Object.keys(op.input_schema.properties).filter(name => !Object.hasOwn(target,name)).join(", ") || "No additional inputs";
    }
    function freedoms() {
        const fields = Array.from(el("target").querySelectorAll("[data-name]"));
        text("freedom",callerChoices(Object.fromEntries(fields.filter(c => c.value !== "").map(c => [c.dataset.name,c.value]))));
        text("unit",money()?.currency || op.unit || "Select a verified budget unit first");
    }
    function accounts() {
        options(el("account"),["",...wallet.accounts.filter(a => a.operations.includes(op.operation)).map(a => a.handle)],value("account"));
    }
    function checkbox(parent,id,caption,initial=false) {
        const label = node("label");
        const c = node("input");
        c.type = "checkbox";
        c.value = id;
        c.checked = initial;
        label.append(c," "+caption);
        parent.append(label);
    }
    function draftDocument() {
        if (!checked("issue") || !native() || value("document")) return;
        lastGrant = pretty({agent_did:value("agent"),credential_handle:value("account"),op:op.operation,
            target:Object.fromEntries((op.grant_target_schema.required || []).map(k => [k,null])),
            expires_at:Math.floor(Date.now()/1000)+3600,limit_calls:1,budget_max:op.meta.budget_field ? "" : null,step_up:true});
        el("document").value = lastGrant;
    }
    function scope() {
        draftDocument();
        const intent = value("intent");
        show("grant",checked("issue"));
        show("inline",checked("issue") && ["publish","attach"].includes(intent));
        show("editor",intent === "publish" || !!selected());
        show("native",native());
        show("guided",!native() && intent === "publish");
        show("form-grant",!native());
        show("document-grant",native());
        show("typed",intent === "delete");
        for (const id of ["pid","rev","enabled","source","fix","insert","import"]) el(id).disabled = intent !== "publish";
        const pins = el("bindings");
        const prior = Array.from(pins.querySelectorAll(":checked"),c => c.value);
        pins.replaceChildren();
        if (["publish","attach","detach"].includes(intent)) {
            pins.append(node("h3",intent === "detach" ? "Detach from selected grants" : "Pin or replace this ID on selected grants"));
            for (const g of wallet.grants.filter(g => !g.revoked && (g.expires_at === null || g.expires_at > Date.now()/1000)))
                checkbox(pins,g.id,[g.id,g.agent_did,g.op,g.attachments.map(key).join(", ")].join(" · "),prior.includes(g.id));
        }
        show("bound-label",op.obligations.includes(value("effect")));
        highlight();
    }
    const operationDrafts = new Map();
    function configure() {
        if (op) {
            const fields = id => new Map(Array.from(el(id).querySelectorAll("[data-name]"),c => [c.dataset.name,c.value]));
            operationDrafts.set(op.operation,{target:fields("target"),args:fields("args"),budget:value("budget"),account:value("account")});
        }
        op = operation();
        accounts();
        text("description",op.description);
        text("schema",pretty({annotations:wallet.annotations,...op}));
        renderFields("target",op.grant_target_schema);
        renderFields("args",op.input_schema,params.has("grant") ? {} : op.sample);
        const saved = operationDrafts.get(op.operation);
        el("budget").value = saved?.budget || "";
        if (saved) {
            el("account").value = saved.account;
            for (const id of ["target","args"])
                el(id).querySelectorAll("[data-name]").forEach(c => { c.value = saved[id].get(c.dataset.name) ?? ""; });
        }
        if (value("document") === lastGrant) el("document").value = "";
        freedoms();
        text("output",Object.keys(op.output_schema.properties || {}).join(", ") || pretty(op.output_schema));
        const boundary = op.meta.boundary;
        text("boundary",boundary.type === "target_enforced" ? "Target enforced. Issued capabilities may remain usable after revocation for up to "+boundary.max_ttl_secs+" seconds." : "Wallet executed. Credentials remain in custody.");
        show("meter",!!op.meta.budget_field);
        show("budget-option",!!op.meta.budget_field);
        options(el("effect"),[["ask","Ask for approval"],["deny","Block"],...op.obligations.map(k => [k,"Limit the result · "+k])]);
        const choices = [["","Every time"]];
        for (const [k,v] of Object.entries(op.input_schema.properties))
            if (v.enum || v.type === "boolean") choices.push(["choice:"+k,"When "+k+" equals"]);
        if (op.meta.budget_field) choices.push(["amount","When amount exceeds"]);
        options(el("condition"),choices);
        operand();
        const attrs = op.cedar_schema[""].actions[op.operation].appliesTo.context.attributes;
        options(el("completion"),[[actionLiteral(),"Action · "+op.operation],...Object.entries(attrs).map(([k,v]) => ["context."+k,k+" · "+v.type]),
            ...Object.entries(attrs.args.attributes).map(([k,v]) => [access(k),k+" · "+v.type])]);
        scope();
    }
    function operand() {
        const condition = value("condition");
        el("operand").replaceChildren();
        if (condition === "amount") {
            field(el("operand"),op.money && ["ask","deny"].includes(value("effect")) ? "Threshold in currency" : "Threshold in units",{type:"integer",minimum:0},true);
            el("operand").querySelector("input").step = "any";
            if (op.money?.units) {
                const label = node("label","Threshold unit");
                const select = node("select");
                select.id = "amount-unit";
                options(select,["",...Object.values(op.money.units).map(m => m.unit)],money()?.unit);
                label.append(select);
                el("operand").append(label);
            }
        }
        if (condition.startsWith("choice:")) {
            const k = condition.slice(7);
            field(el("operand"),k,op.input_schema.properties[k],true);
        }
    }
    function literal(s) {
        if (typeof s === "string" && /[\x00-\x1f]/.test(s)) fail("This literal requires Native Cedar.");
        return JSON.stringify(s);
    }
    const access = k => "context.args["+literal(k)+"]";
    const actionLiteral = () => "Action::"+literal(op.operation);
    const identity = () => value("pid")+"@"+value("rev");
    const guard = () => "!context.approved_step_ups.contains("+literal(identity())+")";
    let compiledInputs, generatedUnit;
    function thresholdUnit() {
        return value("condition") === "amount" ? el("amount-unit")?.value || money()?.unit || op.unit : null;
    }
    const controls = () => JSON.stringify([op.operation,value("effect"),value("condition"),
        el("operand").querySelector("[data-name]")?.value,value("bound"),identity(),el("amount-unit")?.value]);
    function highlight() {
        const parent = el("highlight");
        parent.replaceChildren();
        for (const token of source.split(/(\/\/[^\n]*|"(?:\\.|[^"\\])*"|@[a-z_]+|\b(?:forbid|permit|when|unless|context|principal|action|resource)\b)/g))
            parent.append(/^(?:@|"|\/\/|forbid$|permit$|when$|unless$|context$|principal$|action$|resource$)/.test(token) ? node("strong",token) : document.createTextNode(token));
        text("guard",guard());
        const locked = source !== "" && source !== generated;
        el("compile").disabled = locked;
        text("notice",locked && !native() ? "This source cannot be reproduced by the current template. Edit it in Native Cedar or start a separate draft." :
            source.includes("approved_step_ups") && !source.includes(guard()) ? "Guard identity changed. Review the proposed guard in Native Cedar." : "");
    }
    function setSource(bytes) {
        source = bytes;
        el("source").value = source;
        highlight();
        invalidate();
    }
    async function produce() {
        if (!value("pid") || !value("rev")) fail("Choose an ID and revision first.");
        const effect = value("effect"), condition = value("condition");
        let choice = null;
        const operand = el("operand").querySelector("[data-name]");
        if (operand && !operand.value) fail("Choose a condition value.");
        if (condition === "amount") {
            const unit = thresholdUnit();
            if (checked("issue") && money() && money().unit !== unit)
                fail("Choose a threshold unit that matches the new grant.");
            if (!unit) fail("Choose a verified unit in the grant scope or specify one in Native Cedar.");
            if (effect === "ask" || effect === "deny") {
                const target = {};
                if (op.money?.selector) {
                    const match = Object.entries(op.money.units).find(([,m]) => m.unit === unit);
                    if (!match) fail("Choose a valid unit.");
                    target[op.money.selector] = match[0];
                }
                const draft = await api("draft",{kind:"threshold", operation:op.operation,
                    target, value:operand.value, policy_id:value("pid"), revision:value("rev"), review:effect==="ask"});
                return draft.change.policy.source;
            }
            choice = number(operand.value,"threshold");
        }
        if (condition.startsWith("choice:")) {
            const spec = op.input_schema.properties[condition.slice(7)];
            choice = spec.type === "string" ? operand.value : exactJSON(operand.value);
        }
        const draft = await api("draft",{kind:"restriction",operation:op.operation,
            policy_id:value("pid"),revision:value("rev"),effect,condition,operand:choice,
            bound:op.obligations.includes(effect) ? number(value("bound"),effect) : null,
            unit:thresholdUnit()});
        return draft.change.policy.source;
    }
    async function compile() {
        if (source && source !== generated) fail("Preserve this source in Native Cedar.");
        const before = controls();
        const result = await produce();
        if (before !== controls()) fail("Policy fields changed. Generate again.");
        generated = result;
        generatedUnit = thresholdUnit();
        compiledInputs = controls();
        setSource(generated);
    }
    async function cutoff() {
        const time = await api("cutoff",{local:value("deadline"),zone:value("zone")});
        text("instant",time.local+" "+time.zone+" · "+time.utc+" UTC");
        return time.expires_at;
    }
    async function formGrant() {
        const g = {op:op.operation,agent_did:value("agent"),credential_handle:value("account"),
            target:readFields("target",op.grant_target_schema),limit_calls:checked("unlimited-calls") ? null : number(value("calls"),"maximum calls"),
            budget_max:null,expires_at:checked("unlimited-time") ? null : await cutoff(),step_up:checked("always"),attachments:[]};
        if (op.meta.budget_field && !checked("unlimited-budget")) {
            if (!value("budget")) fail("Enter a budget or explicitly choose No budget limit.");
            const m = money();
            if (m) g.budget_max = (await api("draft",{kind:"amount",operation:op.operation,target:g.target,value:value("budget")})).amount;
            else if (op.unit && !op.money) g.budget_max = number(value("budget"),"total budget");
            else fail("The operation has no verified unit for this selection.");
        }
        return g;
    }
    function policy() {
        if (!value("pid") || !value("rev") || !source) fail("Supply an ID, revision and Cedar source.");
        return {policy_id:value("pid"),policy_revision:value("rev"),source,enabled:checked("enabled")};
    }
    async function change() {
        if (!el("successor").hidden && value("renew-minutes") !== el("renew-minutes").dataset.applied)
            fail("Set the new expiry before reviewing this change.");
        const intent = value("intent");
        const doc = {};
        const p = intent === "publish" ? policy() : selected();
        if (intent && !p) fail("Choose a policy revision.");
        if (intent === "delete") {
            if (checked("issue")) fail("Review deletion separately.");
            return {delete:p.policy_id};
        }
        if (intent === "publish") {
            if (!p.enabled && wallet.policies.some(r => key(r) === key(p) && r.enabled))
                fail("Use Disable wallet-wide use to turn off an existing revision.");
            if (!native() && source === generated && compiledInputs !== controls())
                fail("Guided values changed. Generate Cedar again and review the new source.");
            doc.policy = p;
        }
        if (intent === "disable" && !p.enabled) fail("This revision is already attachment-only.");
        if (intent === "disable") doc.policy = {...binding(p),source:p.source,enabled:false};
        if (checked("issue")) {
            const g = native() ? exactJSON(value("document")) : await formGrant();
            if (intent === "publish" && source === generated && generatedUnit) {
                const m = op.money;
                const unit = m?.selector ? m.units[g.target?.[m.selector]]?.unit : m?.unit || op.unit;
                if (generatedUnit !== unit) fail("Choose a threshold unit that matches the new grant and regenerate Cedar.");
            }
            if (g.op !== op.operation) fail("Select the installed operation named in your grant document.");
            const pins = Array.from(el("attachments").querySelectorAll(":checked"),c => binding(wallet.policies.find(r => key(r) === c.value)));
            if (["publish","attach"].includes(intent) && checked("pin")) pins.push(binding(p));
            g.attachments ||= [];
            for (const pin of pins) if (!g.attachments.some(b => key(b) === key(pin))) g.attachments.push(pin);
            doc.grant = g;
        }
        const rows = [];
        for (const c of el("bindings").querySelectorAll(":checked")) {
            const g = wallet.grants.find(g => g.id === c.value);
            const pins = g.attachments.filter(b => intent === "detach" ? key(b) !== key(p) : b.policy_id !== p.policy_id);
            if (intent !== "detach") pins.push(binding(p));
            if (pins.map(key).sort().join() !== g.attachments.map(key).sort().join())
                rows.push({grant_id:g.id,grant_revision:g.version,attachments:pins});
        }
        if (rows.length) doc.rebind = rows;
        return doc;
    }
    function caseSelector() {
        show("case-agent-label", !value("selector"));
    }
    on("selector",caseSelector,"change");
    function example() {
        const id = value("selector");
        const c = {name:value("case-name") || "Example",args:readFields("args",op.input_schema)};
        if (id) c.grant_id = id;
        else {
            c.agent_did = value("case-agent").trim();
            c.op = op.operation;
            if (!c.agent_did) fail("Select a grant or agent first.");
        }
        for (const [input,key] of [["used","used_calls"],["spent","budget_spent"],["at","occurred_at"]])
            if (value(input)) c[key] = number(value(input),key);
        return c;
    }
    let editing;
    function loadCase() {
        const index = number(value("case-index"),"case number") - 1;
        const entry = readCases()[index];
        if (!entry) fail("Select an existing case.");
        if (entry.op && entry.op !== op.operation) fail("Select the operation for this case first.");
        if (![...el("selector").options].some(o => o.value === (entry.grant_id || ""))) fail("Unknown grant. Edit this case in JSON.");
        el("selector").value = entry.grant_id || "";
        el("case-agent").value = entry.agent_did || "";
        caseSelector();
        renderFields("args",op.input_schema,entry.args);
        el("case-name").value = entry.name || "";
        el("at").value = entry.occurred_at ?? "";
        el("used").value = entry.used_calls ?? "";
        el("spent").value = entry.budget_spent ?? "";
        editing = {index, original:pretty(entry)};
        invalidate();
    }
    function updateCase() {
        const cases = readCases();
        const index = number(value("case-index"),"case number")-1;
        if (index !== editing?.index || pretty(cases[index]) !== editing.original)
            fail("Load this case from JSON before editing.");
        const original = cases[index], typed = example();
        for (const k of ["grant_id","occurred_at","used_calls","budget_spent"]) delete original[k];
        const unknown = Object.fromEntries(Object.entries(original.args).filter(([k]) => !Object.hasOwn(op.input_schema.properties,k)));
        cases[index] = {...original,...typed,args:{...unknown,...typed.args}};
        el("cases").value = pretty(cases);
        editing = null;
        invalidate();
    }
    function readCases() {
        const cases = exactJSON(value("cases"));
        if (!Array.isArray(cases)) fail("Provide an array of cases.");
        return cases;
    }
    async function checkDescription(result) {
        if (result?.description_digest && result.description_digest === wallet.description_digest) return;
        const fresh = await api("load");
        if (!result && fresh.description_digest === wallet.description_digest) return;
        invalidate();
        if (fresh.version !== 1 || !fresh.description_digest) fail("Unsupported wallet description. Reload Studio.");
        const current = op.operation;
        const prior = {effect:value("effect"), condition:value("condition"),
            operand:el("operand").querySelector("[data-name]")?.value, unit:el("amount-unit")?.value};
        if (!fresh.operations.some(o => o.operation === current))
            fail("Operation no longer installed. Reload Studio and choose another operation.");
        Object.assign(wallet,{operations:fresh.operations,annotations:fresh.annotations,
            accounts:fresh.accounts,description_digest:fresh.description_digest});
        options(el("operation"),wallet.operations.map(o => o.operation),current);
        compiledInputs = null;
        configure();
        for (const id of ["effect","condition"]) {
            if (Array.from(el(id).options).some(o => o.value === prior[id])) el(id).value = prior[id];
        }
        operand();
        const input = el("operand").querySelector("[data-name]");
        if (input && prior.operand != null && prior.condition === value("condition")) input.value = prior.operand;
        if (el("amount-unit")) el("amount-unit").value = prior.unit || "";
        scope();
        fail("Operation descriptions changed. Check the refreshed fields, regenerate guided rules and review again.");
    }
    async function simulate(cases) {
        const version = generation;
        const doc = await change();
        const result = await api("simulate",{change:doc,scenarios:cases});
        if (version !== generation) return;
        await checkDescription(result);
        lastCases = cases;
        const panel = el("outcomes");
        panel.replaceChildren();
        panel.dataset.stale = "false";
        if (result.authzen_skipped) panel.append(node("p","External check skipped. Live execution may still be blocked."));
        panel.append(node("p","Local evaluation only. Provider success is never guaranteed."));
        for (const [index,row] of result.results.entries()) {
            panel.append(node("h3",row.name || "Case "+(index+1)));
            if (row.diagnostic) panel.append(node("p",row.diagnostic.message));
            const pair = node("div");
            pair.className = "pair";
            for (const side of ["current","candidate"]) {
                const cell = node("section");
                cell.append(node("h4",side === "current" ? "Current" : "After this change"));
                for (const [label,v] of row[side+"_summary"]) cell.append(node("p",label+" · "+v));
                detail(cell,"Decision evidence",row[side]);
                pair.append(cell);
            }
            panel.append(pair);
            if (row.candidate.verdict === "step_up" && !row.candidate.if_approved) {
                const button = node("button","If I approve once");
                button.onclick = () => {
                    if (version !== generation) return report(new Error("Run a new simulation before trying approval."));
                    simulate(cases.map((c,i) => i === index ? {...c,if_approved:true} : c)).catch(report);
                };
                panel.append(button);
            }
            if (row.mismatches?.length) panel.append(node("pre","Changed expectations\n"+pretty(row.mismatches)));
        }
        return result;
    }
    function impact(plan) {
        const box = el("impact");
        box.replaceChildren();
        box.append(node("p",(wallet.profile || "Local wallet")+" · "+wallet.wallet_did));
        for (const msg of [...plan.errors,...plan.warnings]) box.append(node("p",msg));
        const g = plan.issued;
        if (plan.authority) {
            const facts = plan.authority;
            for (const b of facts.template_bounds) {
                const message = b.effect === "deny" ? "Deny" : "Ask for approval";
                box.append(node("p",message+" above "+b.above+" "+b.unit+" · "+b.revision));
            }
            if (facts.additional_rules.length) box.append(node("p","Additional rules · "+facts.additional_rules.join(", ")));
            if (facts.potential_overlap.length) box.append(node("p","Other grants for this caller and operation · "+facts.potential_overlap.join(", ")));
            if (plan.inspection?.summary) detail(box,"Installed operation",plan.inspection.summary);
        }
        if (g) {
            const m = op.money?.units ? Object.values(op.money.units).find(item => item.unit === g.budget_unit) : op.money;
            if (m && g.budget_max != null) {
                const divisor = 10n ** BigInt(m.digits);
                const total = BigInt(g.budget_max);
                const fraction = m.digits ? "."+String(total % divisor).padStart(m.digits,"0") : "";
                box.append(node("p","Total across calls · "+m.currency+" "+String(total / divisor)+fraction));
            }
            if (plan.agent.account_label) box.append(node("p","Caller · "+g.agent_did));
            box.append(node("h3",(plan.agent.account_label || g.agent_did)+" · "+g.op+" via "+g.credential_handle));
            box.append(node("p",(g.limit_calls == null ? "No call limit" : g.limit_calls+" calls")+" · "+(g.budget_max == null ? (op.meta.budget_field ? "No budget limit" : "Not metered") : g.budget_max+" "+g.budget_unit+" in total")+" · "+(g.expires_utc || "Until revoked")));
            box.append(node("p","Fixed by you · "+pretty(g.target)));
            box.append(node("p","Agent can choose · "+callerChoices(g.target)));
            box.append(node("p","Returned to the agent · "+el("output").textContent));
            box.append(node("p",el("boundary").textContent));
            if (!native()) box.append(node("p",el("instant").textContent));
            box.append(node("p",g.step_up ? "Ask for approval on every invocation." : "Unattended use allowed unless a policy requires approval."));
            if (g.attachments.length) box.append(node("p","Pinned restrictions · "+g.attachments.map(key).join(", ")));
            const published = plan.published;
            if (published && published.source === generated && generatedUnit && generatedUnit !== g.budget_unit)
                fail("The threshold unit differs from the reviewed grant. Regenerate Cedar.");
            const applies = published && (published.enabled || g.attachments.some(b => key(b) === key(published)));
            if (applies && published.source === generated && compiledInputs === controls()) {
                const label = id => el(id).selectedOptions[0].textContent;
                box.append(node("p",label("effect")+" · "+label("condition")+" "+(el("operand").querySelector("[data-name]")?.value || "")+
                    (generatedUnit ? " "+(money()?.currency || generatedUnit) : "")+
                    (op.obligations.includes(value("effect")) ? " · "+value("bound") : "")));
            }
            box.append(node("p","Approval cannot raise the limit or extend access."));
            detail(box,"Technical details · signed requests, identity and generated permit",{agent:plan.agent,grant:g,proof:"Signed, content-bound invocation required"});
        }
        if (plan.published) {
            box.append(node("h3",key(plan.published)+(plan.published.enabled ? " · Wallet-wide" : " · Only where pinned")));
            box.append(node("pre",plan.published.source));
        }
        if (plan.external_check) box.append(node("p","A live external check may still block execution."));
        box.append(node("p","Affected grants · "+(plan.affected_grants.join(", ") || "None")),
            node("p","Pending tasks that may become stale · "+(plan.pending_tasks.join(", ") || "None")));
        if (plan.references.length) box.append(node("pre","Current and historical references\n"+pretty(plan.references)));
        const pair = node("div");
        pair.className = "pair";
        for (const side of ["before","after"]) {
            const cell = node("section");
            cell.append(node("h3",side === "before" ? "Current" : "After this change"));
            for (const p of plan[side].policies) {
                cell.append(node("p",key(p)+(p.enabled ? " · Wallet-wide" : " · Only where pinned")));
                detail(cell,"Source · "+p.source_digest,p.source);
            }
            for (const row of plan[side].grants)
                cell.append(node("p",row.id+" v"+row.version+" · "+(row.attachments.map(key).join(", ") || "No pins")+
                    (plan.inactive_grants.includes(row.id) ? " · Inactive" : plan.affected_grants.includes(row.id) ? "" : " · Unchanged")));
            pair.append(cell);
        }
        box.append(pair);
        detail(box,"Exact reviewed change",plan.change);
        for (const [position,dimensions] of Object.entries(plan.required_acknowledgements)) {
            const grant = plan.limit_review[Number(position)];
            const row = plan.after.grants.find(item => item.id === grant.grant_id);
            box.append(node("p",row.agent_did+" · "+row.credential_handle+" · "+row.op+" · "+pretty(row.target)));
            box.append(node("p",grant.calls+" · "+grant.expiry+" · "+grant.budget+" · "+row.used_calls+" calls used · "+row.budget_spent+" "+row.budget_unit+" used"));
            box.append(node("p",row.step_up ? "Routine approval required" : "Unattended use subject to policy"));
            if (grant.boundary.type === "target_enforced")
                box.append(node("p","Issued artifacts can remain valid for up to "+grant.boundary.max_ttl_secs+" seconds."));
            for (const dim of dimensions) {
                const label = node("label");
                const input = node("input");
                input.type = "checkbox";
                input.dataset.consent = position;
                input.value = dim;
                label.append(input," I accept "+dim.replaceAll("_"," ")+" for "+grant.grant_id);
                box.append(label);
            }
        }
        box.append(node("code",plan.review_digest));
    }
    async function prepare() {
        invalidate();
        const version = generation;
        const doc = await change();
        const result = await api("prepare",doc);
        if (version !== generation) return;
        await checkDescription(result);
        const p = result.published;
        if (p && source === generated && compiledInputs === controls()) {
            // Only the compiler controls are hints. Never retain grant data or case inputs.
            sessionStorage.setItem("template:"+p.source_digest,compiledInputs);
        }
        if (version !== generation) return;
        impact(result);
        if (result.errors.length) return;
        const cases = readCases();
        if (cases.length || lastCases) {
            const run = await simulate(cases.length ? cases : lastCases);
            if (run?.review_digest !== result.review_digest) fail("Wallet changed during simulation. Review again.");
            if (run.results.some(r => r.mismatches?.length)) el("impact").prepend(node("p","Expectations changed. Check the suite above before confirming."));
        }
        if (version !== generation) return;
        if (result.authorization_challenge) {
            detail(el("impact"),"Independent signing challenge",result.authorization_challenge);
            const proof = node("textarea");
            proof.id = "decision-proof";
            proof.dataset.consent = "owner";
            const label = node("label","Signed authorization proof from enrolled approver");
            label.append(proof);
            el("impact").append(label);
        }
        review = result;
        el("commit").disabled = false;
    }
    async function commit() {
        if (!review) fail("Review this change first.");
        el("commit").disabled = true;
        const acknowledgements = {};
        for (const input of el("impact").querySelectorAll("input[data-consent]")) {
            if (!input.checked) { el("commit").disabled=false; fail("Confirm each uncapped limit first."); }
            (acknowledgements[input.dataset.consent] ??= []).push(input.value);
        }
        const proof = review.authorization_challenge ? exactJSON(value("decision-proof")) : undefined;
        const confirmed = await api("confirm",{proof,acknowledgements,change:review.change,review_digest:review.review_digest,
            confirm_delete:review.change.delete ? value("confirmation") : null});
        invalidate();
        const receipt = el("receipt");
        receipt.replaceChildren(node("h3","Change confirmed"));
        if (confirmed.issued) {
            const g = confirmed.issued;
            receipt.append(node("p",g.id+" · revision "+g.version+" · "+g.used_calls+" calls used"));
            const button = node("button","Revoke grant");
            button.onclick = async () => {
                const response = await fetch("/actions/revoke",{method:"POST",body:new URLSearchParams({
                    identifier:g.id,confirmation:g.id,csrf:el("studio").dataset.csrf
                })});
                if (response.ok) location.assign("/grants#issued");
                else report(new Error("Check the grant status and retry revocation."));
            };
            receipt.append(button);
        }
        const reload = node("a","View updated wallet");
        reload.href = confirmed.issued ? "/grants#issued" : "/policies";
        receipt.append(" ",reload);
        el("prepare").disabled = true;
    }
    async function initialize() {
        wallet = await api("load");
        if (wallet.version !== 1) fail("Unsupported wallet description.");
        const initial = wallet.grants.find(g => g.id === params.get("grant"));
        options(el("operation"),wallet.operations.map(o => o.operation),initial?.op || params.get("op"));
        options(el("agent"),["",...wallet.agents.filter(a => a.connected && !a.deactivated).map(a => [a.did,[a.account_label,a.did,a.app_origin].filter(Boolean).join(" · ")])],params.get("did") || initial?.agent_did);
        options(el("selector"),[["","No selector"],["$new","Proposed grant"],...wallet.grants.map(g => [g.id,g.id+" · "+g.op+" · "+g.agent_did])],initial?.id || (checked("issue") ? "$new" : ""));
        options(el("case-agents"),wallet.agents.filter(a => a.connected && !a.deactivated).map(a => a.did));
        caseSelector();
        options(el("revision"),[["","Blank draft"],...wallet.policies.map(p => [key(p),key(p)+(p.enabled ? " · Wallet-wide" : " · Attachment only")])],params.get("policy"));
        text("wide","Wallet-wide now · "+(wallet.policies.filter(p => p.enabled).map(key).join(", ") || "None"));
        if (wallet.policies.length) el("attachments").append(node("h3","Attach existing restrictions"));
        for (const p of wallet.policies) checkbox(el("attachments"),key(p),key(p));
        const deadline = new Date(Date.now()+3600000);
        el("deadline").value = new Date(deadline.getTime()-deadline.getTimezoneOffset()*60000).toISOString().slice(0,16);
        el("zone").value = Intl.DateTimeFormat().resolvedOptions().timeZone;
        if (!checked("issue") && !initial) el("intent").value = "publish";
        configure();
        if (selected()) await loadRevision();
        if (params.get("clone") === "1") {
            if (!initial || initial.revoked || !initial.manifest_sha256 ||
                initial.manifest_sha256 !== op.manifest_sha256)
                fail("The original permission is unavailable, revoked or has a different manifest.");
            const draft = {};
            for (const k of ["agent_did","pinned_kid","op","credential_handle","target","attachments",
                             "limit_calls","budget_max","approval_ttl","step_up"])
                if (Object.hasOwn(initial,k)) draft[k] = initial[k];
            el("issue").checked = true;
            el("mode").value = "Native Cedar";
            el("intent").value = "";
            el("selector").value = "$new";
            caseSelector();
            el("document").value = pretty(draft);
            show("successor",true);
            setExpiry();
            renderFields("args",op.input_schema,initial.target);
            text("description","New permission based on "+initial.id+". Check the account, recipient, limits and pinned rules.");
            scope();
        } else if (initial) {
            el("issue").checked = false;
            renderFields("args",op.input_schema,initial.target);
            text("description",op.description+" · New simulation. Supply missing arguments. Historical values are unknown.");
            scope();
        }
    }
    async function loadRevision() {
        const p = selected();
        if (source && source !== p?.source && !confirm("Replace this draft with the selected source?")) {
            el("revision").value = previous || "";
            return;
        }
        previous = value("revision");
        el("pid").value = p?.policy_id || "";
        el("rev").value = p?.policy_revision || "";
        el("enabled").checked = false;
        el("intent").value = p ? "attach" : "publish";
        el("bindings").replaceChildren();
        setSource(p?.source || "");
        scope();
        // Fail closed even if an editor hint has been corrupted or is out of date.
        if (p && !native()) {
            const digest = await sha256(source);
            if (digest !== p.source_digest || source !== p.source || selected() !== p) return;
            const hint = sessionStorage.getItem("template:"+digest);
            if (!hint) return;
            try {
                const [action,effect,condition,operandValue,limit,id,unit] = JSON.parse(hint);
                if (id !== key(p) || action !== op.operation) return;
                el("effect").value = effect;
                el("condition").value = condition;
                if (effect !== value("effect") || condition !== value("condition")) return;
                operand();
                const input = el("operand").querySelector("[data-name]");
                if (input) input.value = operandValue;
                el("bound").value = limit;
                if (el("amount-unit")) el("amount-unit").value = unit || "";
                if (await produce() === source) {
                    generated = source;
                    generatedUnit = thresholdUnit();
                    compiledInputs = controls();
                    scope();
                }
            } catch { highlight(); }
        }
    }
    function setExpiry() {
        const minutes = Number(value("renew-minutes"));
        if (!Number.isSafeInteger(minutes) || minutes < 1 || minutes > 525600)
            fail("Enter a duration from 1 to 525600 whole minutes.");
        const grant = exactJSON(value("document"));
        grant.expires_at = Math.floor(Date.now()/1000) + minutes * 60;
        el("document").value = pretty(grant);
        el("renew-minutes").dataset.applied = String(minutes);
        invalidate();
    }
    on("update-expiry",setExpiry);
    on("save-change",async () => download("authorization.json",pretty(await change())));
    on("revision",loadRevision,"change");
    function limitControls() {
        el("calls").disabled = checked("unlimited-calls");
        el("deadline").disabled = el("zone").disabled = checked("unlimited-time");
        el("budget").disabled = checked("unlimited-budget");
        if (checked("unlimited-time")) text("instant","Until revoked");
        else text("instant","");
    }
    for (const id of ["unlimited-calls","unlimited-time","unlimited-budget"])
        on(id,limitControls,"change");
    on("operation",() => {
        for (const id of ["unlimited-calls","unlimited-time","unlimited-budget"]) el(id).checked = false;
        el("always").checked = true;
        el("calls").value = "1";
        limitControls();
        configure();
    },"change");
    on("target",freedoms,"input");
    on("condition",operand,"change");
    for (const id of ["intent","issue","effect"]) on(id,scope,"change");
    on("mode",async () => {
        if (checked("issue") && native() && !value("document")) {
            try { lastGrant = pretty(await formGrant()); }
            catch { lastGrant = pretty({agent_did:value("agent"),credential_handle:value("account"),op:op.operation,target:{},expires_at:Math.floor(Date.now()/1000)+3600,limit_calls:1,budget_max:op.meta.budget_field ? "" : null,step_up:true}); }
            el("document").value = lastGrant;
        }
        if (!native() && value("document") && value("document") !== lastGrant) {
            el("mode").value = "Native Cedar";
            fail("Keep this edited grant document in Native Cedar to preserve every field.");
        }
        if (!native()) el("document").value = "";
        scope();
    },"change");
    on("refresh",async () => {wallet.accounts = (await api("load")).accounts; accounts();});
    for (const id of ["deadline","zone"]) on(id,cutoff,"change");
    for (const id of ["pid","rev"]) on(id,highlight,"input");
    on("compile",compile);
    on("source",() => { source = value("source"); highlight(); },"input");
    on("import",async () => setSource(new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(await el("import").files[0].arrayBuffer())),"change");
    function insert(fragment) {
        const editor = el("source");
        const offset = editor.selectionStart;
        editor.setRangeText(fragment,offset,editor.selectionEnd,"end");
        setSource(editor.value);
        editor.focus();
    }
    on("insert",() => insert(value("completion")));
    on("fix",() => {
        if (!value("pid") || !value("rev")) fail("Assign an identity first.");
        const prior = /!context\.approved_step_ups\.contains\("[A-Za-z0-9_.@-]+"\)/;
        if (prior.test(source)) {
            const proposed = source.replace(prior,() => guard());
            if (confirm("Apply this exact edit?\n"+proposed)) setSource(proposed);
        } else insert(guard());
    });
    on("validate",async () => {
        const p = await api("validate",policy());
        text("diagnostic","Validated · "+key(p)+" · "+p.source_digest);
    });
    async function sha256(content) {
        const bytes = await crypto.subtle.digest("SHA-256",new TextEncoder().encode(content));
        return Array.from(new Uint8Array(bytes),v => v.toString(16).padStart(2,"0")).join("");
    }
    on("export",async () => {
        const p = policy();
        const digest = await sha256(p.source);
        download(key(p)+".cedar",p.source);
        download(key(p)+".json",pretty({...p,source_digest:digest}));
    });
    on("load-case",loadCase);
    on("update-case",updateCase);
    on("example",() => {
        el("cases").value = pretty([...readCases(),example()]);
        el("json-cases").open = true;
        invalidate();
    });
    on("simulate",() => simulate([example()]));
    on("suite-run",() => simulate(readCases()));
    on("suite",async () => {
        const file = exactJSON(await el("suite").files[0].text());
        if (!Array.isArray(file.scenarios)) fail("Import a suite containing scenarios.");
        checkExamples(file.scenarios);
        el("cases").value = pretty(file.scenarios);
    },"change");
    function checkExamples(value) {
        if (value == null) return;
        if (typeof value === "object") {
            for (const [key,child] of Object.entries(value)) {
                if (/^(?:authorization|approved_step_ups|owner_approved|proof|credential|cookie|api_key|access_token|secret|password|signature)$/i.test(key))
                    fail("Remove credential and authorization fields from saved cases.");
                checkExamples(child);
            }
        } else if (typeof value === "string" && /(?:https?:\/\/|Bearer\s|SignetProof\s|eyJ[\w-]+\.[\w-]+\.)/i.test(value))
            fail("Redact URLs and authorization material before saving cases.");
    }
    on("download",async () => {
        const scenarios = readCases();
        checkExamples(scenarios);
        const checked = await simulate(scenarios);
        if (checked && confirm("Only save synthetic or redacted examples. Have you checked every field?"))
            download("cases.json",pretty({scenarios}));
    });
    on("prepare",prepare);
    on("commit",commit);
    initialize().catch(report);
})();
