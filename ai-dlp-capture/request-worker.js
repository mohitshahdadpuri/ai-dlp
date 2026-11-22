/* Runs only in the extension service worker; policy never comes from MAIN. */
(() => {
  'use strict';
  const active = new Map();
  chrome.runtime.onMessage.addListener((m, sender, reply) => {
    if (m?.type !== 'AI_DLP_REQUEST_CHECK') return;
    const key = `${sender.tab?.id}:${sender.frameId}`;
    const kind = sender.tab && AIDLP_REQUEST_CORE.route(m.url, sender.url, m.method);
    if (!kind || (active.get(key) || 0) >= 4) { reply({ allow:false }); return; }
    active.set(key, (active.get(key) || 0) + 1);
    (async () => {
      if (new URL(m.url, sender.url).search) return {allow:false};
      const text = AIDLP_REQUEST_CORE.inspect(kind, m.body);
      await AIDLP_POLICY.load();
      // Same fallback defaults as the page; fresh server policy overrides them.
      // Failure to retrieve policy blocks: never silently weaken an admin rule.
      const remote = await fetchPolicies();
      if (!remote.ok) return { allow:false };
      const policies = [...AIDLP_POLICY.enginePolicies(), ...remote.policies];
      const result = await AIDLP_NATIVE.scanText({ text, tool:kind, event:'request-backstop', policies });
      const llmKinds = new Set(['PersonName','Address','DateOfBirth','Organization','BankAccount','MedicalInfo','OtherPII']);
      const effective = new Map();
      for (const policy of policies) for (const detector of policy.detectors || []) effective.set(detector, policy);
      const requireLlm = [...effective].some(([detector,p]) => llmKinds.has(detector) && p.status === 'active' && !['allow','warn'].includes(p.action));
      const counts = new Map();
      for (const match of result.matches || []) {
        if (typeof match.pattern !== 'string' || !['allow','warn','redact','replace','block'].includes(match.action)) continue;
        const key = match.pattern + ':' + match.action;
        const item = counts.get(key) || {category:match.pattern.slice(0,80),action:match.action,count:0};
        item.count++; counts.set(key,item);
      }
      return { allow:AIDLP_REQUEST_CORE.cleanVerdict(result, requireLlm), items:[...counts.values()] };
    })().then(reply, () => reply({ allow:false })).finally(() => {
      const count = (active.get(key) || 1) - 1;
      if (count) active.set(key, count); else active.delete(key);
    });
    return true;
  });
})();
