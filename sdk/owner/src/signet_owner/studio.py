"""Shared authoring workspace for both companion entry points."""
from html import escape


def workspace(csrf: str, issue: bool) -> str:
    return f"""
<section id="studio" data-csrf="{escape(csrf)}" data-issue="{int(issue)}">
<article>
<h2>Author a change</h2>
<div class="pair">
<label>Interface<select id="mode"><option>Guided</option><option>Native Cedar</option></select></label>
<label>Installed operation<select id="operation"></select></label>
</div>
<p id="description"></p>
<details><summary>Action schema, annotations and enforcement</summary><pre id="schema"></pre></details>
<label><input id="issue" type="checkbox" {"checked" if issue else ""}> Give access for future requests</label>
<div id="grant">
<p>This issues standing authority. It never approves a pending invocation.</p>
<div id="form-grant">
<label>Connected agent<select id="agent"></select></label>
<label>Compatible account<select id="account"></select></label>
<a href="/accounts" target="_blank" rel="noopener">Set up account in a new tab</a> <button id="refresh">Refresh accounts</button>
<h3>Fixed by you</h3><p>Required values must be known before issuance. If a resource does not exist yet, create it first and review a separate grant.</p><div id="target" class="pair"></div>
<p>Optional fields left empty are unrestricted within the operation’s limits.</p>
<div class="pair">
<label>Maximum calls<input type="number" min="1" id="calls" value="1" max="100000"></label>
<label><input type="checkbox" id="unlimited-calls"> No call limit</label>
<label id="meter">Total budget across calls <span id="unit"></span><input id="budget" inputmode="decimal"></label>
<label id="budget-option"><input type="checkbox" id="unlimited-budget"> No budget limit</label>
<label><input type="checkbox" id="unlimited-time"> Until revoked</label>
<label>Exclusive cutoff for requests<input id="deadline" type="datetime-local"></label>
<label>IANA time zone<input id="zone"></label>
</div>
<p id="instant" role="status"></p>
<label><input type="checkbox" id="always" checked> Ask every time under this grant</label>
</div>
<div id="successor" hidden>
<p>This creates a separate grant with fresh limits. Existing usage and permissions stay unchanged.</p>
<label>New duration in minutes<input id="renew-minutes" type="number" min="1" max="525600" value="120"></label>
<button id="update-expiry">Set new expiry</button>
</div>
<div id="document-grant" hidden><label>Grant document<textarea id="document" spellcheck="false"></textarea></label></div>
<h3>Agent can choose</h3><p id="freedom"></p><h3>Returned to the agent</h3><p id="output"></p>
<p id="boundary"></p>
<div id="attachments"></div>
</div>
</article>
<article>
<h2>Policy Studio</h2>
<p id="wide"></p>
<label>Start from a revision<select id="revision"></select></label>
<label>Change<select id="intent"><option value="">No policy change</option>
<option value="publish">Publish a restriction</option><option value="attach">Attach or replace a pin</option>
<option value="detach">Detach a pin</option><option value="disable">Disable wallet-wide use</option>
<option value="delete">Delete every revision of this ID</option></select></label>
<div id="editor">
<div class="pair"><label>Policy ID<input id="pid" maxlength="64"></label><label>Immutable revision<input id="rev" maxlength="64"></label></div>
<label><input id="enabled" type="checkbox"> Apply wallet-wide to all current and future grants</label>
<p>Otherwise this revision only applies where pinned. Saving it unattached provides no protection.</p>
<label id="inline"><input type="checkbox" id="pin" checked> Pin to this new grant</label>
<div id="guided">
<label>Restriction<select id="effect"></select></label>
<label>Condition<select id="condition"></select></label>
<div id="operand"></div>
<label id="bound-label">Enforced maximum<input type="number" min="1" id="bound"></label>
<button id="compile">Generate Cedar</button>
</div>
<p id="notice" role="status"></p>
<a href="/policies" target="_blank" rel="noopener">Start a separate draft</a>
<div id="native" hidden>
<label>Import .cedar<input id="import" type="file" accept=".cedar"></label>
<label>Insert schema fact<select id="completion"></select></label>
<button id="insert">Insert at cursor</button>
<label>Cedar source<textarea id="source" rows="10" spellcheck="false" aria-describedby="diagnostic"></textarea></label>
<code id="guard"></code> <button id="fix">Insert or replace approval guard</button>
</div>
<pre id="highlight" aria-label="Exact Cedar source"></pre>
<button id="validate">Validate</button> <button id="export">Export Cedar and identity</button>
<p id="diagnostic" role="status"></p>
</div>
<div id="bindings"></div>
</article>
<article>
<h2>Try a request</h2>
<p>New local simulation against today’s wallet. Hypothetical overrides never reserve calls or dispatch.</p>
<label>Example grant<select id="selector"></select></label>
<label id="case-agent-label">Agent DID for simulation without a grant selector
<input id="case-agent" list="case-agents"></label><datalist id="case-agents"></datalist>
<div id="args" class="pair"></div>
<div class="pair"><label>Hypothetical usage in calls<input id="used" type="number" min="0"></label>
<label>Hypothetical spent in budget units<input id="spent" type="number" min="0"></label>
<label>Hypothetical time in UTC seconds<input id="at" type="number"></label>
<label>Case name<input id="case-name"></label></div>
<button id="example">Add case</button>
<label>Case number<input id="case-index" type="number" value="1" min="1"></label>
<button id="load-case">Edit case in fields</button> <button id="update-case">Update selected case</button>
<details id="json-cases"><summary>Request and context JSON · saved cases and expectations</summary>
<label>Scenarios<textarea id="cases" rows="9">[]</textarea></label>
<label>Import suite<input id="suite" type="file" accept=".json"></label>
<p>Save only synthetic or redacted examples. Never enter credentials, proofs or live approvals.</p>
<button id="download">Save cases locally</button></details>
<button id="simulate">Try a request</button> <button id="suite-run">Run suite</button>
<div id="outcomes" aria-live="polite"></div>
</article>
<article><h2>Review</h2>
<button id="prepare">Review change</button>
<button id="save-change">Save draft for CLI</button>
<div id="impact"></div>
<label id="typed" hidden>Type the policy ID to delete all revisions<input id="confirmation"></label>
<button id="commit" disabled>Confirm reviewed change</button> <a href="/{"grants" if issue else "policies"}">Cancel</a>
<div id="receipt" role="status"></div>
</article>
<p tabindex="-1" id="problem" role="alert"></p>
</section>
<script src="/studio.js" defer></script>
"""
