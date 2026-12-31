// Verify the recorded Stellar testnet evidence with no keys and no account.
// Usage: npm run verify:testnet   (Node 20+, uses global fetch)
const CONTRACT = 'CCAAEKXCLJSPWKXWZ4UNNBBNG4NB3DN4JDEU2HFNKWENEQ7FSZQK6FIR';
const TXS = [
  ['deploy', '47522f53261444d9499779463bf25bf0e588ee96d2f7b736982e765bca2d840a'],
  ['init', '37a1cc4d21d60ca87db049bfc33da18ed1c4050cea7ec6c889382dc03e1f2d45'],
  ['set_policy', '3c2c8182065cd7949784e73c66491ad586923bcadae5238cd93b0b26aa0e51de'],
  ['authorize ALLOW (0)', 'b34a807a64652a2c767a243b95841beec24b8a70d419a324118fd122af62192b'],
  ['replay DENY (1)', '4c4374de6af95e82a091707dae6501deae2264b9cd6d9a489b0cd4d23ecd5c25'],
  ['unknown counterparty DENY (1)', '96fcc5fc7e398fbd5cbf56af1d1948c77ffe1ad99f817950f1d7d2b002fed101'],
  ['large REQUIRE_APPROVAL (2)', '51d7febeb30c722a2390106a833a6bda042359db7b28c316255c2eb281b59dc9'],
];
console.log(`contract: ${CONTRACT}`);
let failed = 0;
for (const [label, hash] of TXS) {
  const res = await fetch(`https://horizon-testnet.stellar.org/transactions/${hash}`);
  const body = await res.json().catch(() => ({}));
  const ok = res.ok && body.successful === true;
  if (!ok) failed++;
  console.log(`${ok ? 'OK  ' : 'FAIL'} ${label} ledger=${body.ledger ?? '?'} at=${body.created_at ?? '?'} ${hash}`);
}
if (failed) { console.error(`${failed} transaction(s) did not verify`); process.exit(1); }
console.log('all recorded testnet transactions verified successful');
