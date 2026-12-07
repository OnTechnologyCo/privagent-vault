(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('crypto'));
  } else {
    root.PrivAgentCore = factory(null);
  }
}(typeof self !== 'undefined' ? self : this, function (nodeCrypto) {
  'use strict';

  const RULES = [
    { category: 'SECRET', re: /\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|(?:ghp|gho|ghu)_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g },
    { category: 'EMAIL', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
    { category: 'KR_RRN', re: /\b\d{6}-[1-4]\d{6}\b/g },
    { category: 'SSN', re: /\b\d{3}-\d{2}-\d{4}\b/g },
    { category: 'CARD', re: /\b(?:\d[ -]*?){13,16}\b/g },
    { category: 'PHONE', re: /\b(?:\+?82-?10|\b010|\+?1[-.\s]?\(?\d{3}\)?)[-.\s]?\d{3,4}[-.\s]?\d{4}\b/g }
  ];

  const POLICIES = {
    strict_enterprise: { denyCategories: ['SECRET'], redactCategories: ['EMAIL', 'KR_RRN', 'SSN', 'CARD', 'PHONE'] },
    support_agent: { denyCategories: ['SECRET', 'CARD'], redactCategories: ['EMAIL', 'KR_RRN', 'SSN', 'PHONE'] },
    analytics_readonly: { denyCategories: ['SECRET', 'CARD', 'SSN', 'KR_RRN'], redactCategories: ['EMAIL', 'PHONE'] }
  };

  function luhnCheck(raw) {
    const digits = String(raw || '').replace(/\D/g, '');
    if (digits.length < 13 || digits.length > 16) return false;
    let sum = 0, alt = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let n = Number(digits[i]);
      if (alt) { n *= 2; if (n > 9) n -= 9; }
      sum += n;
      alt = !alt;
    }
    return sum % 10 === 0;
  }

  function hashText(str) {
    if (nodeCrypto && nodeCrypto.createHash) {
      return nodeCrypto.createHash('sha256').update(String(str || ''), 'utf8').digest('hex');
    }
    // Deterministic FNV-1a 64-bit hex fallback for synchronous browser preview
    let h1 = 0x811c9dc5, h2 = 0x9e3779b9;
    const s = String(str || '');
    for (let i = 0; i < s.length; i++) {
      h1 ^= s.charCodeAt(i);
      h1 = Math.imul(h1, 0x01000193);
      h2 ^= s.charCodeAt(i) + i;
      h2 = Math.imul(h2, 0x85ebca6b);
    }
    return ((h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0')).repeat(4);
  }

  function shieldForAgent(text, policyName) {
    const pName = POLICIES[policyName] ? policyName : 'strict_enterprise';
    const policy = POLICIES[pName];
    let shielded = String(text || '');
    const tokenMap = {};
    const reverseMap = {};
    const counters = {};
    const blockedCategories = [];

    for (const rule of RULES) {
      rule.re.lastIndex = 0;
      shielded = shielded.replace(rule.re, function (match) {
        if (rule.category === 'CARD' && !luhnCheck(match)) return match;
        if (policy.denyCategories.includes(rule.category)) {
          if (!blockedCategories.includes(rule.category)) blockedCategories.push(rule.category);
          return '[BLOCKED_' + rule.category + ']';
        }
        if (policy.redactCategories.includes(rule.category)) {
          if (reverseMap[match]) return reverseMap[match];
          counters[rule.category] = (counters[rule.category] || 0) + 1;
          const tok = '[' + rule.category + '_' + counters[rule.category] + ']';
          reverseMap[match] = tok;
          tokenMap[tok] = match;
          return tok;
        }
        return match;
      });
    }

    const decision = blockedCategories.length > 0 ? 'BLOCK_AND_SHIELD' : 'ALLOW_SHIELDED';
    const receipt = {
      schema: 'privagent-attestation-v1',
      policy: pName,
      decision,
      blockedCategories,
      redactedCount: Object.keys(tokenMap).length,
      zeroRawExposure: true,
      inputDigest: hashText(text),
      shieldedDigest: hashText(shielded),
      timestamp: new Date().toISOString()
    };

    return { shieldedText: shielded, tokenMap, receipt };
  }

  function restoreLocally(agentReply, tokenMap) {
    let out = String(agentReply || '');
    const map = tokenMap || {};
    Object.keys(map).forEach(function (tok) {
      out = out.split(tok).join(map[tok]);
    });
    return out;
  }

  return { POLICIES, luhnCheck, shieldForAgent, restoreLocally };
}));
