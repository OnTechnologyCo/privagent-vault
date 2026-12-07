'use strict';

const assert = require('assert');
const core = require('../src/privagent-core');

const raw = 'Customer alice@bank.example, phone 010-9876-5432, SSN 123-45-6789, key sk-proj-1234567890abcdefghijklmnop.';
const res = core.shieldForAgent(raw, 'strict_enterprise');

assert.strictEqual(res.receipt.decision, 'BLOCK_AND_SHIELD');
assert.ok(res.receipt.blockedCategories.includes('SECRET'));
assert.strictEqual(res.receipt.redactedCount, 3);
assert.ok(!res.shieldedText.includes('alice@bank.example'));
assert.ok(res.shieldedText.includes('[BLOCKED_SECRET]'));
assert.strictEqual(res.receipt.inputDigest.length, 64);

const restored = core.restoreLocally('Sent confirmation to [EMAIL_1] and [PHONE_1].', res.tokenMap);
assert.ok(restored.includes('alice@bank.example') && restored.includes('010-9876-5432'));

console.log('PRIVAGENT_TESTS_PASSED:', JSON.stringify({ decision: res.receipt.decision, redacted: res.receipt.redactedCount, blocked: res.receipt.blockedCategories }));
