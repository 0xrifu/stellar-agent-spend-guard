// Verify the recorded Stellar testnet evidence with no keys and no account.
// Checks, per transaction: Horizon `successful`, the invoked function name
// (decoded from the operation's Sym parameter), and — while Soroban RPC
// retention lasts (~7 days) — the contract's `decision` event decoded from
// contractEventsXdr, asserting code / paid / amount / nonce / memo / vault /
// emitting contract ID. After RPC retention the
// event check is reported as expired, never silently passed.
// Usage: npm run verify:testnet   (Node 20+, uses global fetch)
const CONTRACT = 'CCBXJEX3GAAZONXIBUKHGGJKGQUHHX3S43ZDPMD7HRTF36BVTWDNM5IG';
// [label, hash, expected function|null, expected decision code|null,
//  expected paid|null, expected amount|null, expected nonce|null,
//  expected memo|null, expected vault|null]
const TXS = [
  ['deploy', '4868c667a99605c9e1db033a4935ddb096c408c4ab386a2f908fcf6583a1810e', null, null, null, null, null, null, null],
  ['init', '2e20d0d6d1ddae5640dce6c68e96157f910554f49e5049d0518f77612bdef595', 'init', null, null, null, null, null, null],
  ['set_policy (fail-closed per-asset XLM + allowlist)', 'b0947e26bc6ab3aa27ccf4a897506afcb3a959d329bd064824e9e865180a6eda', 'set_policy', null, null, null, null, null, null],
  ['authorize_and_pay ALLOW paid 0.5 XLM memo inv-1', '7df2b062ec3a91b2fbe8c249ffab6ac195d0d4a964f4a787502805e92f52b213', 'authorize_and_pay', 0, true, '5000000', 'a1', 'inv-1', false],
  ['replay DENY, nothing paid', '36ad1e9f757b6904119ee8ea6336bef45c39670931f15e20cdafc9237568c3dc', 'authorize_and_pay', 1, false, '5000000', 'a1', 'inv-1', false],
  ['unknown counterparty DENY', '2159576a94a04f0b9e7723ff74557b7274e989ec90a221d2c3c7ed60a5d69330', 'authorize_and_pay', 1, false, '5000000', 'a2', 'inv-1', false],
  ['large REQUIRE_APPROVAL, nothing paid', 'e3a3116becfcd2d2c39619ddb157f65e554d3cd9c9c4457d73ef0b21c1c2b02d', 'authorize_and_pay', 2, false, '35000000', 'a3', 'inv-2', false],
  ['approve exact 3.5 XLM memo inv-2', '02e407ed870f0551a12e2687fe3db9faf99aa70d5198acfe603a62f03f951709', 'approve', null, null, null, null, null, null],
  ['authorize_and_pay approved ALLOW paid 3.5 XLM', '9a92ea6e5b57ed91670b3e6b8144041fa001557f71e7082581cba4a33441d0a9', 'authorize_and_pay', 0, true, '35000000', 'a3', 'inv-2', false],
  ['vault fund 1 XLM owner -> contract', '079f02ee544208f98836c23e806a5cd6d84a3e2cc6cfdcd66c790c88228cec33', 'transfer', null, null, null, null, null, null],
  ['authorize_and_pay_vault ALLOW paid 0.5 XLM', '44b761dcaa41057e1b1b1d65d8c80122da90da5fd804285402574e15000b508d', 'authorize_and_pay_vault', 0, true, '5000000', 'v1', 'vault-1', true],
  ['owner_withdraw remaining 0.5 XLM', 'd996d75d0c48e4f79c5148f13bc98dd2942f12d1a2582db7a9d1e2aea5474ab3', 'owner_withdraw', null, null, null, null, null, null],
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
// StrKey encode a contract hash (version byte 16 = 'C', CRC16-XMODEM).
function contractStrKey(hashBytes) {
  const payload = Buffer.concat([Buffer.from([16]), hashBytes]);
  let crc = 0;
  for (const b of payload) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) : (crc << 1);
    crc &= 0xffff;
  }
  const full = Buffer.concat([payload, Buffer.from([crc & 0xff, crc >> 8])]);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0, out = '';
  for (const b of full) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += alphabet[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}
function decisionEvent(contractEventsXdr) {
  for (const group of contractEventsXdr ?? []) {
    for (const evB64 of group) {
      const r = reader(evB64);
      r.u32();                       // ext
      const contractId = r.u32() ? contractStrKey(r.bytes(32)) : null;
      r.u32();                       // type
      r.u32();                       // body version
      const topics = [];
      const n = r.u32();
      for (let i = 0; i < n; i++) topics.push(scVal(r));
      const data = scVal(r);
      if (topics[0] === 'decision') return { ...data, contractId };
    }
  }
  return null;
}

console.log(`contract: ${CONTRACT}`);
let failed = 0;
for (const [label, hash, fn, code, paid, amount, nonce, memo, vault] of TXS) {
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
        if (ev.amount !== amount) problems.push(`event amount ${ev.amount} != ${amount}`);
        if (ev.nonce !== nonce) problems.push(`event nonce ${ev.nonce} != ${nonce}`);
        if (ev.memo !== memo) problems.push(`event memo ${ev.memo} != ${memo}`);
        if (ev.vault !== vault) problems.push(`event vault ${ev.vault} != ${vault}`);
        if (ev.contractId !== CONTRACT) problems.push(`event contract ${ev.contractId} != ${CONTRACT}`);
        eventNote = ` event={code:${ev.code},paid:${ev.paid},amount:${ev.amount},nonce:${ev.nonce},memo:${ev.memo},vault:${ev.vault},contract:ok}`;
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
