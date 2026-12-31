// Verify the recorded Stellar testnet evidence with no keys and no account.
// Checks, per transaction: Horizon `successful`, the invoked function name
// (decoded from the operation's Sym parameter), and — while Soroban RPC
// retention lasts (~7 days) — the contract's `decision` event decoded from
// contractEventsXdr (code / paid / amount / nonce). After RPC retention the
// event check is reported as expired, never silently passed.
// Usage: npm run verify:testnet   (Node 20+, uses global fetch)
const CONTRACT = 'CDRJBBWMRAP5QCITL3DZ6R4PH3JZYL2IZBJUZRHUGBCW5DVHQXRDKYKM';
// [label, hash, expected function|null, expected decision code|null, expected paid|null]
const TXS = [
  ['deploy', '5b7c9818fadfbe85c7c6e3848f54dcf983f3b1f17672d3fcb52d756ebf564933', null, null, null],
  ['init', '9b59feb6c29ce6f5eac358915233b1ee9ea8baac06766a3e5abcbd3f623cdfd6', 'init', null, null],
  ['set_policy (per-asset XLM)', '9bd612c5b84392209410ed27642bb34d30128b39f43b7583bbee43e94fee7a30', 'set_policy', null, null],
  ['authorize_and_pay ALLOW paid 0.5 XLM', '68499d7881d1d2b464b506a96f9e291ee44343f2521d357fd9be0c730b6f8e91', 'authorize_and_pay', 0, true],
  ['replay DENY, nothing paid', 'ee8e4b824c3c93b3b7df92282f121a874a4aabe2d681b95bc0ba28b16909e12e', 'authorize_and_pay', 1, false],
  ['unknown counterparty DENY', '227a972a3494437b1689c1e71b5e3d7390680d0cb514e0000e0f62f003bd289d', 'authorize', 1, false],
  ['large REQUIRE_APPROVAL, nothing paid', 'd1a316bdb98afc0f67996901d47c13bae2d3731fd90cc2d9a677ea8e2343cddd', 'authorize_and_pay', 2, false],
  ['approve exact 3.5 XLM payment', '13ac9d49739bef966e9c8b6d504d80703ef4c5b6c34b8e9fc4a735b9b3c70b34', 'approve', null, null],
  ['authorize_and_pay approved ALLOW paid 3.5 XLM', '520728046d83f9465076dca43b492b3f4dcf2f2b0efc14a5c52eefffec6f5408', 'authorize_and_pay', 0, true],
];

// --- minimal XDR ScVal decoder (only the types our events/params use) ---
function reader(b64) {
  const buf = Buffer.from(b64, 'base64');
  let off = 0;
  return {
    u32() { const v = buf.readUInt32BE(off); off += 4; return v; },
    bytes(n) { const v = buf.subarray(off, off + n); off += n; return v; },
    str() {
      const len = this.u32();
      const v = this.bytes(len).toString('utf8');
      off += (4 - (len % 4)) % 4;
      return v;
    },
  };
}
function scVal(r) {
  const type = r.u32();
  switch (type) {
    case 0: return r.u32() !== 0;                       // bool
    case 1: return null;                                // void
    case 3: return r.u32();                             // u32
    case 4: return r.u32() | 0;                         // i32
    case 10: {                                          // i128
      const hi = BigInt(r.u32()) << 96n | BigInt(r.u32()) << 64n;
      const lo = BigInt(r.u32()) << 32n | BigInt(r.u32());
      const v = hi | lo;
      return (v >= (1n << 127n) ? v - (1n << 128n) : v).toString();
    }
    case 13: { const len = r.u32(); const b = r.bytes(len); r.bytes((4 - (len % 4)) % 4); return b.toString('hex'); }
    case 14: case 15: return r.str();                   // string / symbol
    case 16: {                                          // vec (optional)
      if (!r.u32()) return null;
      const n = r.u32(); return Array.from({ length: n }, () => scVal(r));
    }
    case 17: {                                          // map (optional)
      if (!r.u32()) return null;
      const n = r.u32(); const out = {};
      for (let i = 0; i < n; i++) out[scVal(r)] = scVal(r);
      return out;
    }
    case 18: {                                          // address
      const kind = r.u32();
      if (kind === 0) { r.u32(); return 'G:' + r.bytes(32).toString('hex'); }
      if (kind === 1) return 'C:' + r.bytes(32).toString('hex');
      throw new Error(`address kind ${kind} not decoded`);
    }
    default: throw new Error(`ScVal type ${type} not decoded`);
  }
}
function decisionEvent(contractEventsXdr) {
  for (const group of contractEventsXdr ?? []) {
    for (const evB64 of group) {
      const r = reader(evB64);
      r.u32();                       // ext
      if (r.u32()) r.bytes(32);      // contract id (optional hash)
      r.u32();                       // type
      r.u32();                       // body version
      const topics = [];
      const n = r.u32();
      for (let i = 0; i < n; i++) topics.push(scVal(r));
      const data = scVal(r);
      if (topics[0] === 'decision') return data;
    }
  }
  return null;
}

console.log(`contract: ${CONTRACT}`);
let failed = 0;
for (const [label, hash, fn, code, paid] of TXS) {
  const problems = [];
  const res = await fetch(`https://horizon-testnet.stellar.org/transactions/${hash}`);
  const body = await res.json().catch(() => ({}));
  if (!res.ok || body.successful !== true) problems.push('horizon not successful');
  if (fn) {
    const ops = await (await fetch(
      `https://horizon-testnet.stellar.org/transactions/${hash}/operations`)).json().catch(() => ({}));
    const sym = ops?._embedded?.records?.[0]?.parameters?.[1];
    let gotFn = null;
    try { gotFn = sym ? scVal(reader(sym.value)) : null; } catch { /* reported below */ }
    if (gotFn !== fn) problems.push(`function ${gotFn} != ${fn}`);
  }
  let eventNote = '';
  if (code != null) {
    const rpc = await (await fetch('https://soroban-testnet.stellar.org', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getTransaction', params: { hash } }),
    })).json().catch(() => ({}));
    const result = rpc?.result;
    if (result?.status === 'SUCCESS') {
      const ev = decisionEvent(result.events?.contractEventsXdr);
      if (!ev) problems.push('decision event missing');
      else {
        if (ev.code !== code) problems.push(`event code ${ev.code} != ${code}`);
        if (ev.paid !== paid) problems.push(`event paid ${ev.paid} != ${paid}`);
        eventNote = ` event={code:${ev.code},paid:${ev.paid},amount:${ev.amount},nonce:${ev.nonce}}`;
      }
    } else {
      eventNote = ' event=EXPIRED-RPC-RETENTION (horizon+function still checked)';
    }
  }
  if (problems.length) failed++;
  console.log(`${problems.length ? 'FAIL' : 'OK  '} ${label} ledger=${body.ledger ?? '?'}${eventNote} ${hash}${problems.length ? ' :: ' + problems.join('; ') : ''}`);
}
if (failed) { console.error(`${failed} transaction(s) did not verify`); process.exit(1); }
console.log('all recorded testnet transactions verified (successful + function + decision event where RPC retention allows)');
