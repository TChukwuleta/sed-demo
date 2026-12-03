import { generateSecretKey, getPublicKey, finalizeEvent } from "nostr-tools/pure";
import {
  buildCapabilitySignal,
  parseCapabilitySignal,
  buildAttestation,
  parseAttestation,
  verifyEventSignature,
  evaluateTrust,
} from "@openbitcoin-africa/sed-sdk";

const now = Math.floor(Date.now() / 1000);
const DAY = 60 * 60 * 24;

function line(title) {
  console.log("\n" + "=".repeat(70) + `\n${title}\n` + "=".repeat(70));
}

// Two real keypairs, standing in for two independent services. "You" are
// the caller: evaluateTrust only needs the pubkeys you already trust
// (the anchors), not a keypair of your own.
const sahel = { sk: generateSecretKey() };
sahel.pk = getPublicKey(sahel.sk);
const northgate = { sk: generateSecretKey() };
northgate.pk = getPublicKey(northgate.sk);

console.log("You trust Sahel Rails directly (your anchor).");
console.log("Northgate Liquidity is a stranger you're deciding whether to deal with.\n");
console.log("Sahel Rails pubkey:    ", sahel.pk);
console.log("Northgate Liquidity pubkey:", northgate.pk);

// ---------------------------------------------------------------------
line("1. DISCOVERY — Northgate posts a capability signal");
// ---------------------------------------------------------------------
const signalTemplate = buildCapabilitySignal({
  nip05: "northgate@example.com",
  regions: ["NG", "KE"],
  currencies: ["NGN", "KES"],
  rails: ["lightning", "mobile-money"],
  capacityTier: "high",
  expiration: now + 90 * DAY,
  endpoint: { url: "https://northgate.example.com/sed", port: 443 },
  createdAt: now,
});
const signedSignal = finalizeEvent(signalTemplate, northgate.sk);
const parsedSignal = parseCapabilitySignal(signedSignal);
console.log("Signal parses:", parsedSignal.ok);
console.log("Signal signature is genuine:", isEventSignatureValidSafe(signedSignal));

// ---------------------------------------------------------------------
line("2. TRUST — Sahel Rails attests, after dealing with Northgate");
// ---------------------------------------------------------------------
const supportTemplate = buildAttestation({
  subject: northgate.pk,
  type: "settlement",
  relationshipStart: now - 60 * DAY,
  lastActive: now - 40 * DAY,
  verifiedRails: ["lightning"],
  highestVolumeTier: "tier_3",
  slaCompliance: "target_met",
  disputeMaliciousActor: false,
  createdAt: now - 40 * DAY,
});
const signedSupport = finalizeEvent(supportTemplate, sahel.sk);
const parsedSupport = parseAttestation(signedSupport);
console.log("Attestation parses:", parsedSupport.ok);
console.log("Attestation signature is genuine:", isEventSignatureValidSafe(signedSupport));

// ---------------------------------------------------------------------
line("3. EVALUATE — is Northgate trustworthy, from where you stand?");
// ---------------------------------------------------------------------
const earlyEvidence = evaluateTrust(
  northgate.pk,
  [parsedSupport.value],
  [sahel.pk],
  { type: "settlement" },
  { now: now - 30 * DAY },
);
console.log(JSON.stringify(earlyEvidence, null, 2));

// ---------------------------------------------------------------------
line("4. THINGS CHANGE — 40 days later, Sahel disputes the same tuple");
// ---------------------------------------------------------------------
const disputeTemplate = buildAttestation({
  subject: northgate.pk,
  type: "settlement",
  relationshipStart: now - 60 * DAY,
  lastActive: now,
  verifiedRails: ["lightning"],
  highestVolumeTier: "tier_3",
  slaCompliance: "target_missed",
  disputeMaliciousActor: true,
  createdAt: now,
});
const signedDispute = finalizeEvent(disputeTemplate, sahel.sk);
const parsedDispute = parseAttestation(signedDispute);
console.log("Dispute attestation parses:", parsedDispute.ok);

// ---------------------------------------------------------------------
line("5. EVALUATE AGAIN — same anchor, both pieces of evidence given");
// ---------------------------------------------------------------------
const laterEvidence = evaluateTrust(
  northgate.pk,
  [parsedSupport.value, parsedDispute.value],
  [sahel.pk],
  { type: "settlement" },
  { now },
);
console.log(JSON.stringify(laterEvidence, null, 2));

// ---------------------------------------------------------------------
line("RESULT");
// ---------------------------------------------------------------------
const checks = [
  ["Signal, built and parsed from the published package", parsedSignal.ok],
  ["Support attestation, signed with a real key, parsed", parsedSupport.ok],
  ["First evaluation: direct trust, no dispute", earlyEvidence.reliability === "direct" && !earlyEvidence.overriddenByAnchorDispute],
  ["Dispute attestation, signed with a real key, parsed", parsedDispute.ok],
  ["Second evaluation: the newer dispute overrides the old support", laterEvidence.overriddenByAnchorDispute === true],
];
for (const [label, passed] of checks) {
  console.log((passed ? "PASS  " : "FAIL  ") + label);
}
const allPassed = checks.every(([, passed]) => passed);
console.log("\n" + (allPassed ? "ALL CHECKS PASSED" : "SOMETHING FAILED, see above"));

function isEventSignatureValidSafe(event) {
  const result = verifyEventSignature(event);
  return result.ok;
}