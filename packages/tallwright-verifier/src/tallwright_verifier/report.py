# SPDX-License-Identifier: Apache-2.0
"""One self-contained page that re-does the arithmetic in the reader's own browser.

The whole product rests on a sentence somebody says in a dispute: *that is a file from your own
system, you could have typed it yesterday.* Answering it has always required the doubting side to
obtain a program and run it. That is one step, and one step is where people stop.

So: a page. The opposing lawyer opens a file, and their own browser recomputes the record's hash,
walks the inclusion proof, and says whether it lands on the root the operator signed. No install,
no account, nothing of ours running on a server.

**What it checks, and it is deliberately the half that needs no trust inputs:**
the leaf (RFC 8785 canonicalisation, then SHA-256), and the RFC 9162 audit path up to the signed
root. Both are arithmetic over bytes already in the file. Nothing here needs a key, a registry, a
reference time or a certificate — which is exactly why it can run in a browser with no help.

**What it does NOT check, said on the page itself and not only here:** the signatures, whose keys
they are, whether the cosigning organization is separate, the timestamp, and — the one a lawyer
most needs spelled out — what the record SAYS. The page shows an address, never the text. Those need trust inputs
a reader obtains out of band, and a page that pretended to check them would be checking the
producer's own claims against the producer's own file. That is the failure this product exists to
avoid, so the page refuses it in public rather than quietly. Nor does it check the two fields the
record carries outside its hash, which nothing can: the page shows them, and marks each such row as
not checked, because beneath a green line an unmarked row reads as confirmed.

**Why the browser is the right place for the canonicalisation.** RFC 8785 defines its number and
string serialisation in terms of ECMAScript, so `JSON.stringify` over key-sorted objects IS the
canonical form for the value shapes a record contains. There is no library to trust here and no
approximation: the specification points at the runtime this page is already running in.
"""

from __future__ import annotations

import html

from .bundle import EvidenceBundle, unwrap
from .verify import outside_the_hash
import json
from typing import Any

_CHECKED = (
    "the record's own hash, and that it sits at the stated position under the root the operator "
    "signed"
)

_SCRIPT = r"""
// ---- RFC 8785 (JCS) --------------------------------------------------------------------------
// The specification defines its serialisation in ECMAScript terms, so sorted keys plus
// JSON.stringify IS the canonical form for the value shapes a record contains. No library.
function jcs(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(jcs).join(",") + "]";
  const keys = Object.keys(value).sort();
  return "{" + keys.map(k => JSON.stringify(k) + ":" + jcs(value[k])).join(",") + "}";
}

// ---- bytes -----------------------------------------------------------------------------------
const enc = new TextEncoder();
async function sha256(bytes) { return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)); }
function cat() {
  const parts = [...arguments];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0; for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}
function b64(s) { return Uint8Array.from(atob(s), c => c.charCodeAt(0)); }
function hex(u8) { return [...u8].map(b => b.toString(16).padStart(2, "0")).join(""); }
function same(a, b) { return a.length === b.length && a.every((x, i) => x === b[i]); }

// ---- RFC 9162 §2 -----------------------------------------------------------------------------
const leafHash = e => sha256(cat(new Uint8Array([0x00]), e));
const nodeHash = (l, r) => sha256(cat(new Uint8Array([0x01]), l, r));

// The verifier's own algorithm, transcribed. A negative or out-of-range index is refused before
// anything is hashed: the index comes from the file, and a saturating shift on a negative would
// give every leaf a family of aliases that verify against the same signed root.
async function verifyInclusion(entry, index, treeSize, root, proof) {
  if (!(index >= 0 && index < treeSize)) return false;
  let fn = index, sn = treeSize - 1;
  let r = await leafHash(entry);
  for (const p of proof) {
    if (sn === 0) return false;
    if ((fn & 1) || fn === sn) {
      r = await nodeHash(p, r);
      if (!(fn & 1)) { while (fn && !(fn & 1)) { fn >>= 1; sn >>= 1; } }
    } else {
      r = await nodeHash(r, p);
    }
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && same(r, root);
}

// ---- the check ---------------------------------------------------------------------------------
// UNHASHED is written into the page above this script, from the same reading of the record that
// marks those rows "outside the hash", so what this script leaves out and what the table says it
// left out are one list.
async function run() {
  const bundle = EXHIBIT.bundle || EXHIBIT;
  const record = Object.assign({}, bundle.record);
  for (const f of UNHASHED) delete record[f];   // attached after sealing, never inside the hash

  const digest = await sha256(enc.encode(jcs(record)));
  const leaf = cat(new Uint8Array([0x12, 0x20]), digest);   // multihash: sha2-256, 32 bytes
  const root = b64(bundle.checkpoint.root_hash);
  const proof = (bundle.inclusion_proof || []).map(b64);

  const ok = await verifyInclusion(leaf, bundle.leaf_index, bundle.checkpoint.tree_size, root, proof);

  document.getElementById("leaf").textContent = "f" + hex(leaf);
  document.getElementById("root").textContent = hex(root);
  const box = document.getElementById("verdict");
  box.className = ok ? "verdict ok" : "verdict bad";
  box.querySelector("strong").textContent = ok
    ? "The record is unaltered and sits where this file says."
    : "This record does NOT hash into the signed root.";
  box.querySelector("span").textContent = ok
    ? "Recomputed in this browser from the file alone. Nothing was sent anywhere."
    : "Either the record was changed after sealing, or the position stated here is not its position.";
}
run().catch(e => {
  const box = document.getElementById("verdict");
  box.className = "verdict bad";
  box.querySelector("strong").textContent = "This file could not be checked.";
  box.querySelector("span").textContent = String(e);
});
"""

_STYLE = """
:root{--ink:#14181a;--soft:#4a524e;--rule:#d6d9d2;--paper:#f1f2ee;--card:#fafaf7;
--good:#2f6b5e;--goodw:#e3ede9;--bad:#a8422a;--badw:#f5e4de}
@media(prefers-color-scheme:dark){:root{--ink:#e8ebe7;--soft:#a7b0ab;--rule:#2a312f;--paper:#101413;
--card:#171c1b;--good:#6fbba6;--goodw:#17302a;--bad:#e0846a;--badw:#331b14}}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.6 ui-sans-serif,system-ui,sans-serif}
.wrap{max-width:52rem;margin:0 auto;padding:2.5rem 1.25rem 5rem}
h1{font-size:1.6rem;margin:0 0 .3rem;letter-spacing:-.01em}
.sub{color:var(--soft);margin:0 0 2rem}
.verdict{border-radius:6px;padding:1.1rem 1.25rem;margin:0 0 2rem;border:1px solid var(--rule)}
.verdict.ok{background:var(--goodw);border-color:var(--good)}
.verdict.bad{background:var(--badw);border-color:var(--bad)}
.verdict strong{display:block;font-size:1.05rem;margin-bottom:.25rem}
.verdict span{color:var(--soft);font-size:.92rem}
h2{font-size:1rem;margin:2rem 0 .75rem;padding-bottom:.4rem;border-bottom:1px solid var(--rule)}
table{border-collapse:collapse;width:100%;font-size:.92rem}
td{padding:.4rem .8rem .4rem 0;border-bottom:1px solid var(--rule);vertical-align:top}
td:first-child{color:var(--soft);white-space:nowrap;width:14rem}
code,.mono{font-family:ui-monospace,"SFMono-Regular",Consolas,monospace;font-size:.85em;
word-break:break-all}
.note{background:var(--card);border:1px solid var(--rule);border-left:3px solid var(--bad);
border-radius:0 4px 4px 0;padding:1rem 1.2rem;margin-top:2rem}
.note p{margin:.4rem 0}
ul{margin:.4rem 0;padding-left:1.2rem}
li{margin:.2rem 0;color:var(--soft)}
.unsigned{display:block;margin-top:.2rem;color:var(--bad);font:600 .8rem/1.4 ui-sans-serif,system-ui,sans-serif;
word-break:normal}
"""

_OUTSIDE = (
    "outside the hash, not checked: written after sealing and covered by no signature, so the line at "
    "the top of this page says nothing about it"
)


def _rows(record: dict[str, Any], outside: tuple[str, ...]) -> str:
    """Every field of the record, verbatim, and the ones outside its hash marked as such.

    No payload exists here to leak. The fields outside the hash are shown too, because they are in the
    file, but under the green line they read as part of what it confirmed. Anyone holding the file can
    write into them without turning it red, so each such row says it was not checked.
    """
    out = []
    for key in sorted(record):
        value = record[key]
        shown = json.dumps(value) if not isinstance(value, str) else value
        mark = f'<span class="unsigned">{_OUTSIDE}</span>' if key in outside else ""
        out.append(
            f'<tr><td>{html.escape(key)}</td><td class="mono">{html.escape(str(shown))}{mark}</td></tr>'
        )
    return "\n".join(out)


def _embed(exhibit: dict[str, Any]) -> str:
    """The exhibit as JSON that cannot escape the ``<script>`` element holding it.

    ``json.dumps`` escapes quotes and backslashes and never ``<``. A producer-chosen field —
    ``record_id``, ``action_type``, ``actor_authority``, ``gap_manifest.notes``, the origin —
    containing ``</script>`` therefore closed the tag, and everything after it was parsed as HTML.
    Demonstrated end to end through the real product path: ``tallwright record`` takes ``record_id``
    as an unvalidated string, and the resulting page had four script tags where an honest one has
    two. The verdict box could be set to green over an exhibit the CLI verifier calls INVALID, and
    the embedded constant could be swapped for a genuine bundle while the table went on showing the
    tampered record — the exact "shown one thing, check another" failure this module says it
    avoids by embedding rather than fetching.

    The producer is the party under examination and this page exists for the doubting side. That
    makes the one audience it is for the one audience it can be aimed at.

    ``\\u003c`` and friends are ordinary JSON string escapes, so the value a reader sees and the
    value the script parses are identical — nothing is hidden, only spelled so it cannot end a
    tag.
    """
    return (
        json.dumps(exhibit).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    )


def render(exhibit: dict[str, Any]) -> str:
    """A single self-contained page that re-checks this exhibit in the reader's browser.

    Takes the exported file as parsed JSON — the `{bundle, producer_asserted_trust}` wrapper or a
    bare bundle, since a reader may hold either.

    The exhibit is embedded verbatim, which is the point: the reader can read the JSON in the page
    source and confirm that what the script hashed is what they were given. A page that fetched the
    evidence from somewhere would be a page that could be shown one thing and check another.

    It opens the file the way the VERDICT opens it, and refuses the same ones. This used to
    read the fields itself, so a shape :meth:`EvidenceBundle.from_dict` refuses — an
    unrecognised ``bundle_schema_version``, a timestamp token carrying both kinds' proof
    material, a ``leaf_index`` that is not a number — still produced a page. A court would
    then hold a document making statements about a file this same program calls unreadable.
    Refusing here rather than testing for it makes the divergence unrepresentable: there is
    one reader, and the page is downstream of it.

    The same reading says which fields are outside the record's hash (:func:`outside_the_hash`), and
    both the script that leaves them out of the leaf and the rows that say so are given that one list.
    """
    outside = outside_the_hash(EvidenceBundle.from_dict(unwrap(exhibit)).record)
    bundle = unwrap(exhibit)
    record = {k: v for k, v in bundle["record"].items()}
    origin = bundle["checkpoint"]["origin"]
    anchor = bundle.get("anchor") or {}
    cosigs = anchor.get("cosignatures") or []
    # The operator THIS FILE names. Separation is judged against the reader's own policy,
    # which this page does not have and must never pretend to — but a cosignature whose
    # org equals the operator the same file states is a contradiction the file carries on its
    # own face, and saying so needs nobody's directory.
    operator_org = anchor.get("operator_org")
    who = (
        "".join(
            "<li>"
            + html.escape(f"{c.get('org', '?')} ({c.get('witness_id', '?')})")
            + (
                html.escape(f" — states it saw this at {c['attested_at']}")
                if c.get("attested_at")
                else ""
            )
            + (
                html.escape(
                    " — this file names the same organization as the log's operator, "
                    "so this line shows no separate party"
                )
                if operator_org is not None and c.get("org") == operator_org
                else ""
            )
            + "</li>"
            for c in cosigs
        )
        or "<li>no cosignature in this file — nobody outside the operator has attested it</li>"
    )

    return f"""<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Exhibit — {html.escape(origin)}</title>
<style>{_STYLE}</style>
<div class="wrap">
<h1>Exhibit for record <code>{html.escape(str(record.get("record_id", "?")))}</code></h1>
<p class="sub">Log <code>{html.escape(origin)}</code> · leaf {html.escape(str(bundle["leaf_index"]))} of
{html.escape(str(bundle["checkpoint"]["tree_size"]))}</p>

<div class="verdict" id="verdict"><strong>Checking…</strong><span></span></div>

<h2>What this page checked</h2>
<p>{_CHECKED}. It recomputed the record's hash from the record itself (RFC 8785 canonicalisation,
then SHA-256) and walked the RFC 9162 audit path to the root. <strong>Everything happened in this
browser</strong>, from this file alone — nothing was sent anywhere and nothing was fetched.</p>

<table>
<tr><td>recomputed leaf</td><td class="mono" id="leaf"></td></tr>
<tr><td>signed root</td><td class="mono" id="root"></td></tr>
</table>

<h2>What the file says about itself</h2>
<table>{_rows(record, outside)}</table>
<p class="sub" style="margin-top:.75rem">There is no conversation here. <code>payload_hash</code> is
a fingerprint of it; the text itself is disclosed separately, deliberately, by whoever holds it.</p>

<h2>Who this file says signed this log's root</h2>
<ul>{who}</ul>

<div class="note">
<p><strong>What this page did NOT check, and you should not read it as if it had.</strong></p>
<ul>
<li>the operator's signature on the root, and whether that key is theirs</li>
<li>the cosignature above, and whether that organization is genuinely separate from the operator</li>
<li>the timestamp, and whether its authority is one you trust</li>
<li><strong>what this record actually says.</strong> This file carries an address, never the text.
Whoever holds it discloses the plaintext and the per-record salt separately, and that disclosure is
checked against the address — not against this page</li>
<li>{" and ".join(f"<code>{html.escape(name)}</code>" for name in outside)}, which the record carries
outside its hash. They are written after sealing and covered by no signature: whatever they say,
anyone holding this file could have written it</li>
</ul>
<p>Each of those needs something this file cannot supply about itself: a key, a registry, a
reference time, a certificate — obtained from somewhere the producer does not control. A page that
claimed to check them would be checking the producer's claims against the producer's file.</p>
<p>For those, run the verifier, which is free, against a policy you assemble yourself,
or redo the arithmetic from the exhibit format specification that comes with it. Both are described
where you got this file.</p>
</div>
</div>
<script>const EXHIBIT = {_embed(exhibit)};</script>
<script>const UNHASHED = {json.dumps(list(outside))};
{_SCRIPT}</script>
"""
