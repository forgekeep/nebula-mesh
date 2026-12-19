// stdin: rendered New Host form from TestHostFormsOfferFreeIPSuggestions.
const assert = require('node:assert/strict');
const { JSDOM } = require('jsdom');
const { window } = new JSDOM(require('node:fs').readFileSync(0, 'utf8'), {
    runScripts: 'outside-only', url: 'https://example.test/ui/hosts/new',
});
const doc = window.document;
const network = doc.getElementById('network-select');
const rows = doc.getElementById('nebula-ip-rows');
const calls = [];
// Deliver late responses even after cancellation.
window.fetch = (url, {signal}) => new Promise(resolve => calls.push({url, signal, resolve}));
window.eval([...doc.scripts].find(s => s.textContent.includes('nebula-ip-rows')).textContent);
function change(el, value, event = 'change') {
    el.value = value;
    el.dispatchEvent(new window.Event(event, {bubbles: true}));
}
change(network, 'net-suggest');
change(rows.querySelector('input'), '10.0.0.7', 'input');
doc.querySelector('[data-action="add-ip"]').click();
const row = rows.children[1];
const input = row.querySelector('input');
const button = row.querySelector('[data-action="suggest-ip"]');
button.click();
change(row.querySelector('select'), '2001:db8::/64');
button.click();
assert.equal(calls[1].url.searchParams.get('cidr'), '2001:db8::/64');
assert.equal(calls[1].url.searchParams.get('exclude'), '10.0.0.7');
change(network, 'net-other');
button.click();
assert.equal(calls[2].url.searchParams.get('network_id'), 'net-other');
assert.equal(calls[2].url.searchParams.get('cidr'), '10.1.0.0/24');
change(input, '10.1.0.9', 'input');
for (const call of calls) {
    assert.ok(call.signal.aborted);
    call.resolve({ok: true, status: 200, json: async () => '10.0.0.1'});
}
setImmediate(() => {
    assert.equal(input.value, '10.1.0.9');
    assert.equal(rows.querySelector('input').value, '10.0.0.7');
    window.close();
});
