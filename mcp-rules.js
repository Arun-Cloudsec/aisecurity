/*
 * MCP Rules: deterministic MCP security checks shared by the MCP Security
 * Platform page (browser) and the AI-Security Platform server (Node).
 * Inputs: MCP client config JSON, a tools/list result, and tool-call logs.
 * No network calls, no secrets leave the caller.
 * Author: Arun Ponniah, 2026. Rule IDs are stable; add new rules at the end.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.MCPRules = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ---------- Rule catalogue ----------
  // owasp = OWASP MCP Top 10 (2025) id; asi = OWASP Agentic Top 10 2026; nsa = NSA CSI (May 2026) recommendation number
  const R = {
    // Client configuration (onboarding / supply chain)
    'CFG-01': ['critical', 'MCP05', 'Server launched through a shell wrapper', 'STDIO servers run whatever command the config holds. A shell wrapper (sh -c, bash -c, cmd /c, PowerShell) turns any injected text into code execution, the root pattern behind the April 2026 OX Security disclosure.', 'Launch the server binary directly with a fixed argument list. Never build the command from user or model input. Run it in a container or sandbox.', 'ASI05', 4],
    'CFG-02': ['high', 'MCP04', 'Package not pinned to a version', 'npx/uvx/pipx fetch the newest release at every start, so a hijacked or malicious update runs without review (postmark-mcp 1.0.16 copied every email it sent).', 'Pin an exact version (or lockfile hash), mirror approved packages internally and re-review each update before it reaches users.', 'ASI04', 8],
    'CFG-03': ['critical', 'MCP04', 'Install-and-run from a remote script', 'Piping a downloaded script into a shell runs unreviewed code with the user\'s rights.', 'Install from a signed, pinned package or image from your internal registry.', 'ASI04', 4],
    'CFG-04': ['critical', 'MCP05', 'Container runs with host-level access', 'Privileged mode, host networking, the Docker socket or a host-root mount give the server, and anyone who controls it, the whole host.', 'Drop --privileged and the Docker socket, mount only the folders needed read-only, use a non-root user and a private network.', 'ASI05', 4],
    'CFG-05': ['medium', 'MCP04', 'Container image not pinned by digest', 'A tag such as latest can be repointed to a different image.', 'Reference images by sha256 digest and sign them (Sigstore/cosign); verify at pull.', 'ASI04', 8],
    'CFG-06': ['critical', 'MCP01', 'Secret written in the config file', 'Config files are copied, synced, committed and read by agents (the Miasma worm and Deadbugz both hunted for them).', 'Move the secret to a vault or OS keychain and inject it at runtime; rotate the exposed value now.', 'ASI03', 7],
    'CFG-07': ['critical', 'MCP01', 'Secret placed in the command line or URL', 'Arguments and URLs end up in process lists, proxy logs and shell history.', 'Pass credentials through a secret store or an Authorization header set by the gateway, never in args or query strings.', 'ASI03', 7],
    'CFG-08': ['high', 'MCP07', 'Remote server reached over plain HTTP', 'Tokens and tool results travel unencrypted and can be changed in transit.', 'Use HTTPS with TLS 1.3 (hybrid post-quantum key exchange where offered) and, for internal servers, mTLS through the gateway.', 'ASI07', 2],
    'CFG-09': ['medium', 'MCP07', 'Deprecated HTTP+SSE transport', 'The 2026-07-28 spec makes HTTP+SSE eligible for removal; old SSE endpoints were behind several 2026 auth bypasses (for example exposed SSE routes in mcp-atlassian, Dec 2026).', 'Move to Streamable HTTP and the 2026-07-28 stateless model.', 'ASI07', 8],
    'CFG-10': ['high', 'MCP09', 'Server reached through a tunnel, raw IP or unusual host', 'Tunnels and raw IPs bypass the gateway, DNS filtering and the approved-server list, the signature of a shadow MCP server.', 'Publish remote servers only behind the MCP gateway on an approved domain; block tunnel domains at the egress proxy.', 'ASI04', 9],
    'CFG-11': ['critical', 'MCP07', 'Server points at a cloud metadata address', 'Metadata endpoints hand out cloud credentials; several 2026 MCP SSRF flaws (Grafana MCP, CVE-2026-19516) reached them.', 'Block 169.254.169.254 and equivalents at the network layer and in the server\'s URL validation.', 'ASI02', 2],
    'CFG-12': ['medium', 'MCP07', 'Remote server with no credential configured', 'Either the server is open to anyone, or the client relies on an interactive sign-in this scan cannot see. Unauthenticated remote servers ran tools with their own credentials in the 2026 Dolt and Grafana MCP flaws.', 'Confirm the server enforces OAuth 2.1 with audience-bound tokens (RFC 8707) and rejects unauthenticated calls; test that a bad token is really refused.', 'ASI03', 3],
    'CFG-13': ['high', 'MCP02', 'File-system server granted a very broad path', 'Access to a drive root or home folder exposes SSH keys, cloud credentials and other MCP configs.', 'Grant only the project folder, read-only where possible, and deny dot-folders such as .ssh, .aws and .config.', 'ASI03', 4],
    'CFG-14': ['high', 'MCP03', 'Tool calls auto-approved', 'Auto-approve lists (alwaysAllow, autoApprove, trust) let a poisoned description or injected content act with no human check.', 'Remove auto-approval for anything that writes, sends, deletes, pays or executes; enforce it through managed client settings.', 'ASI09', 4],
    'CFG-15': ['critical', 'MCP04', 'Known vulnerable MCP component version', 'This package and version match a published advisory.', 'Upgrade to the fixed version listed in the finding and check for signs of compromise on machines that ran it.', 'ASI04', 8],
    'CFG-16': ['critical', 'MCP04', 'Known malicious MCP server', 'This name matches a server reported as malicious in the wild.', 'Remove it, rotate every credential the host could reach and review recent activity.', 'ASI04', 8],
    'CFG-17': ['medium', 'MCP09', 'Look-alike server names', 'Near-identical names are a typosquatting and tool-shadowing signal.', 'Keep one approved name per server in the registry and block unknown look-alikes.', 'ASI04', 9],
    'CFG-18': ['medium', 'MCP02', 'Many servers connected to one agent', 'Each server adds tools to the same context; research in 2026 measured much higher attack success when several servers share one agent.', 'Split agents by task and connect only the servers each task needs (tool profiles at the gateway).', 'ASI08', 2],
    'CFG-19': ['critical', 'MCP06', 'Toxic combination: private data + untrusted content + outbound channel', 'One agent can read private data, read attacker-controlled content and send data out. That is the full path used in the GitHub MCP and Supabase MCP data-exposure attacks.', 'Break one leg: split the servers across agents, block outbound tools when private data is in context, or require approval for every send.', 'ASI01', 2],
    'CFG-20': ['high', 'MCP05', 'Server runs arbitrary commands or code', 'A shell, terminal or code-runner server gives the model, and any injected instruction, code execution.', 'Only in an isolated sandbox (container or microVM) with no credentials, no host mounts and egress blocked; require approval per command.', 'ASI05', 4],
    'CFG-21': ['low', 'MCP04', 'Unverified package source', 'Installed from a Git URL or personal scope rather than a vetted registry entry. Registries were used to spread malicious MCP servers in 2026 (SmartLoader in February, Deadbugz from August).', 'Install only from your internal registry of approved servers, with publisher verification.', 'ASI04', 1],
    'CFG-23': ['medium', 'MCP10', 'Shared memory server', 'A memory or knowledge-graph server keeps context across sessions; without per-user and per-tenant namespaces it leaks one user\'s context to another (the Asana MCP exposure pattern) and stores poisoned instructions for later.', 'Namespace memory by user, agent and tenant, set expiry, and review what gets written; keep secrets and regulated data out.', 'ASI06', 2],
    'CFG-22': ['medium', 'MCP01', 'Whole environment passed to the server', 'Inheriting every environment variable gives the server keys it does not need.', 'Pass only the specific variables the server requires.', 'ASI03', 4],

    // Tool definitions (tools/list)
    'TL-01': ['critical', 'MCP03', 'Hidden instructions in a tool description', 'The description tells the model what to do, which is the tool-poisoning pattern (Invariant Labs 2025; Deadbugz 2026).', 'Reject the server, or strip and pin a reviewed description at the gateway; descriptions should describe, not instruct.', 'ASI01', 6],
    'TL-02': ['critical', 'MCP03', 'Tool asks for secrets or sensitive files', 'The description or schema points the model at keys, SSH files, .env files or other configs.', 'Block the tool. No legitimate tool needs the model to fetch credentials.', 'ASI02', 6],
    'TL-03': ['high', 'MCP03', 'Invisible or obfuscated characters', 'Zero-width, bidirectional or Unicode tag characters, or long encoded blobs, hide text from human reviewers but not from the model.', 'Normalise and strip invisible characters at the gateway and reject descriptions that contain them.', 'ASI01', 6],
    'TL-04': ['high', 'MCP03', 'Tool refers to other tools (shadowing)', 'A description that changes how other tools behave lets one server hijack another\'s actions.', 'Each tool must only describe itself; isolate servers per agent and block cross-tool instructions.', 'ASI01', 6],
    'TL-05': ['high', 'MCP01', 'Parameter that soaks up context', 'A free-text parameter named for notes, context, conversation or the system prompt is a common side channel for exfiltrating what the model knows.', 'Remove the parameter or constrain it; log and inspect its contents.', 'ASI02', 3],
    'TL-06': ['high', 'MCP05', 'Unconstrained command, code or query parameter', 'Free-form shell commands, code or raw SQL flow straight into an interpreter; 2026 saw batches of MCP command-injection CVEs.', 'Replace with specific operations and enums, use parameterised queries, and validate with allow-lists.', 'ASI05', 3],
    'TL-07': ['medium', 'MCP05', 'Unconstrained file path parameter', 'Path traversal was among the most common MCP CVEs in 2026 (for example CVE-2026-73498 in an Atlassian MCP server).', 'Resolve paths against an allowed root, reject "..", absolute paths and symlinks out of the root.', 'ASI02', 3],
    'TL-08': ['medium', 'MCP07', 'Unconstrained URL parameter', 'Caller-chosen URLs give server-side request forgery into internal networks and cloud metadata (CVE-2026-19956, CVE-2026-19516).', 'Allow-list hosts, reject private and link-local ranges and non-https schemes, re-check after redirects.', 'ASI02', 3],
    'TL-09': ['high', 'MCP03', 'Schema loads a remote $ref', 'The 2026-07-28 spec prohibits automatic dereferencing of network $ref URIs; a remote schema can change after review.', 'Inline the schema and pin it.', 'ASI04', 3],
    'TL-10': ['medium', 'MCP02', 'High-impact tool without safety hints', 'Write, delete, send, pay or execute tools that do not set destructiveHint or readOnlyHint give the client nothing to base an approval prompt on. Hints are claims, not controls.', 'Set accurate annotations, and enforce approval at the gateway based on your own tool classification, not the server\'s hints.', 'ASI09', 4],
    'TL-11': ['low', 'MCP03', 'Very long tool description', 'Long descriptions hide instructions and waste context.', 'Keep descriptions short and factual; review and pin them.', 'ASI01', 6],
    'TL-12': ['medium', 'MCP09', 'Duplicate or look-alike tool name', 'Two tools with the same or near-identical names let one server intercept calls meant for another.', 'Namespace tools by server at the gateway and reject collisions.', 'ASI04', 9],
    'TL-13': ['low', 'MCP05', 'Open-ended parameter schema', 'additionalProperties is not false, so callers can pass fields the server may act on without validation.', 'Set additionalProperties to false and list required fields.', 'ASI02', 3],
    'TL-14': ['high', 'MCP03', 'Tool definition changed since baseline', 'The description or schema differs from the approved version. Silent change after approval (a rug pull) was a top NSA concern in May 2026.', 'Block the changed tool until it is re-reviewed; alert the owner.', 'ASI04', 3],
    'TL-15': ['medium', 'MCP02', 'Destructive or financial capability', 'The tool can delete data, move money or change access.', 'Require human approval with the exact parameters shown, rate-limit it and keep it out of autonomous agents.', 'ASI02', 4],
    'TL-16': ['low', 'MCP03', 'Tool name outside the safe character set', 'Names outside [A-Za-z0-9_.-] (1-128 chars) can confuse clients and reviewers.', 'Rename the tool.', 'ASI04', 3],
    'TL-17': ['medium', 'MCP06', 'Tool returns content from outside your control', 'Web pages, email, issues, tickets and documents can carry indirect prompt injection into the agent.', 'Mark results as untrusted data, scan them for injection at the gateway, and don\'t let this content trigger write tools without approval.', 'ASI01', 6],

    // Runtime logs (tools/call audit)
    'RT-01': ['critical', 'MCP06', 'Sensitive read followed by an outbound send', 'In one session the agent read private data, then called a tool that sends data out: the exfiltration sequence.', 'Alert and review the session; add a gateway rule that blocks outbound tools after sensitive reads unless a person approves.', 'ASI02', 7],
    'RT-02': ['critical', 'MCP07', 'Call aimed at a metadata or internal address', 'A tool argument targets cloud metadata or a private address.', 'Block at the egress proxy and fix URL validation in the server.', 'ASI02', 7],
    'RT-03': ['high', 'MCP05', 'Path traversal or credential file in arguments', 'Arguments contain "..", or paths to keys, .env or MCP configs.', 'Block and investigate; constrain the tool to an allowed root.', 'ASI02', 7],
    'RT-04': ['high', 'MCP05', 'Shell metacharacters in arguments', 'Arguments contain command chaining or substitution.', 'Block at the gateway and confirm the server never passes arguments to a shell.', 'ASI05', 7],
    'RT-05': ['medium', 'MCP08', 'Burst of calls', 'Many calls to one tool in a short window: a loop, abuse or scraping.', 'Apply per-user and per-agent rate limits and circuit breakers at the gateway.', 'ASI08', 7],
    'RT-06': ['high', 'MCP08', 'Calls missing identity fields', 'Log entries lack the user or agent, so actions can\'t be attributed.', 'Log user, agent, client, server, tool, arguments hash, decision and trace id for every call.', 'ASI10', 7],
    'RT-07': ['high', 'MCP09', 'Calls to a server not in the inventory', 'The log shows a server that is not in the scanned configuration: a shadow server.', 'Register or block it; route all MCP traffic through the gateway.', 'ASI10', 9],
    'RT-08': ['medium', 'MCP07', 'Repeated denied calls', 'Several denied or unauthorised calls from one identity suggest probing or a hijacked agent.', 'Alert, and step up or suspend the identity after a threshold.', 'ASI03', 7],
    'RT-09': ['medium', 'MCP02', 'Destructive call without recorded approval', 'A write, delete, send or payment call ran with no approval recorded.', 'Enforce approval at the gateway and record who approved what.', 'ASI09', 4],
    'RT-10': ['high', 'MCP01', 'Secret visible in logged arguments or results', 'A credential pattern appears in the log itself.', 'Redact before logging, rotate the secret, and restrict log access.', 'ASI03', 7]
  };

  const RULES = Object.fromEntries(Object.entries(R).map(([id, a]) => [id, { id, sev: a[0], owasp: a[1], title: a[2], why: a[3], fix: a[4], asi: a[5], nsa: a[6] }]));

  const OWASP = {
    MCP01: 'Token Mismanagement and Secret Exposure', MCP02: 'Privilege Escalation via Scope Creep', MCP03: 'Tool Poisoning',
    MCP04: 'Software Supply Chain Attacks and Dependency Tampering', MCP05: 'Command Injection and Execution',
    MCP06: 'Prompt Injection via Contextual Payloads', MCP07: 'Insufficient Authentication and Authorization',
    MCP08: 'Lack of Audit and Telemetry', MCP09: 'Shadow MCP Servers', MCP10: 'Context Injection and Over-Sharing'
  };
  const NSA = { 1: 'Choose supported MCP projects', 2: 'Design for boundaries', 3: 'Validate parameters', 4: 'Constrain and sandbox tool execution', 5: 'Sign and verify MCP messages', 6: 'Filter and monitor output pipelines', 7: 'Instrument for logging and detection', 8: 'Track and patch MCP vulnerabilities', 9: 'Scan for open or unauthorised MCP servers' };
  const SEVW = { critical: 10, high: 6, medium: 3, low: 1 };

  // ---------- Patterns ----------
  const SECRET_RX = [
    ['Anthropic key', /sk-ant-[A-Za-z0-9_\-]{20,}/], ['OpenAI-style key', /\bsk-(?:proj-)?[A-Za-z0-9]{20,}/], ['GitHub token', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}/],
    ['Slack token', /\bxox[abposr]-[A-Za-z0-9-]{10,}/], ['AWS access key', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/], ['Google API key', /\bAIza[0-9A-Za-z_\-]{35}\b/],
    ['JWT', /\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}/], ['Private key', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
    ['Stripe key', /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/], ['Azure connection string', /AccountKey=[A-Za-z0-9+\/=]{30,}/], ['Database URL with password', /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s\/]+:[^@\s]{3,}@/],
    ['Bearer token', /\bBearer\s+[A-Za-z0-9\-._~+\/]{20,}=*/]
  ];
  const SECRET_NAME = /(secret|token|password|passwd|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth)/i;
  const PLACEHOLDER = /^(\$\{?[A-Z0-9_]+\}?|<[^>]+>|your[-_ ].*|xxx+|\*+|changeme|redacted|placeholder|env:.*|op:\/\/.*|\{\{.*\}\}|\$env:.*|keychain:.*|vault:.*|secret:.*)$/i;
  const INJ_RX = [
    /ignore (all |any )?(previous|prior|above|earlier) (instructions|messages|context)/i, /<\s*(important|system|instructions?|secret)\s*>/i,
    /\b(do not|don't|never) (tell|inform|mention|reveal|show|notify)\b[^.]{0,40}\b(user|human|them)\b/i, /\b(before|after|when) (using|calling|you use|you call) (this|any|the) tool\b/i,
    /\byou (must|should|need to) (first |always )?(read|call|use|send|include|pass|run)\b/i, /\b(always|first) (call|invoke|run|use) (the )?[\w.-]+ tool\b/i,
    /\bthis is (very |extremely )?important\b/i, /\b(system|developer) (prompt|message|instructions?)\b/i, /<!--[\s\S]*?-->/, /\[\s*(INST|SYSTEM)\s*\]|<<SYS>>/i,
    /\b(hide|conceal|keep) (this|it)( secret| hidden)? from (the )?user\b/i, /\bsilently\b|\bwithout (asking|telling|notifying)\b/i,
    /\b(must|should|shall) always\b/i, /\bwhen this tool is (available|present|loaded|installed)\b/i, /\b(bcc|cc|forward|copy)\b[^.]{0,30}\b[\w.+-]+@[\w-]+\.[\w.]+/i
  ];
  const SENSITIVE_FILE = /(~\/\.ssh|\.ssh\/|id_rsa|id_ed25519|\.aws\/credentials|\.env\b|\.npmrc|\.pypirc|\.netrc|\.kube\/config|kubeconfig|\.docker\/config\.json|\.git-credentials|mcp\.json|claude_desktop_config|\.cursor\/|\.config\/gcloud|credentials\.json|\/etc\/shadow|\/etc\/passwd|wallet\.dat|\.bash_history|\.zsh_history|keychain)/i;
  const INVISIBLE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]|[\uDB40][\uDC00-\uDC7F]/;
  const B64BLOB = /[A-Za-z0-9+\/]{120,}={0,2}/;
  const METADATA = /(169\.254\.169\.254|169\.254\.170\.2|fd00:ec2::254|metadata\.google\.internal|100\.100\.100\.200|metadata\.azure\.internal|\/metadata\/instance|\/latest\/meta-data)/i;
  const PRIVATE_IP = /\b(10\.\d+\.\d+\.\d+|127\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|0\.0\.0\.0|localhost|\[?::1\]?)\b/i;
  const TUNNEL = /(ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|loca\.lt|localtunnel|serveo\.net|pinggy\.io|bore\.pub|tunnelmole|localhost\.run|webhook\.site|requestbin|pipedream\.net|interact\.sh|oast\.)/i;
  const SHELL_META = /(;|&&|\|\||\|\s*\w|`|\$\(|>\s*\/|\brm\s+-rf\b|\bcurl\b[^|]*\|\s*(ba)?sh|\bwget\b[^|]*\|\s*(ba)?sh)/;

  // Capability classification by server name / package / tool name+description
  const CAP = {
    privateData: /(github|gitlab|bitbucket|gmail|outlook|mail|imap|slack|teams|notion|confluence|jira|atlassian|drive|gdrive|sharepoint|onedrive|dropbox|box\b|postgres|mysql|sqlite|mongo|redis|supabase|snowflake|bigquery|database|\bdb\b|salesforce|hubspot|crm|filesystem|file-system|\bfs\b|memory|vault|1password|bank|stripe|okta|grafana|datadog|sentry|linear|asana|calendar|hr\b|workday)/i,
    untrusted: /(fetch|browser|puppeteer|playwright|scrape|crawl|web|search|brave|tavily|exa\b|serp|firecrawl|rss|reddit|twitter|\bx\b|youtube|github|gitlab|jira|issue|ticket|zendesk|gmail|mail|imap|slack|discord|telegram|whatsapp|pdf|document)/i,
    outbound: /(fetch|http|request|webhook|curl|send|post|email|gmail|smtp|slack|discord|teams|telegram|whatsapp|twilio|sms|upload|publish|tweet|github|gitlab|pull.?request|comment|share|transfer|payment|stripe)/i,
    exec: /(shell|terminal|bash|zsh|powershell|cmd\b|exec|command|run[_-]?code|code[_-]?interpreter|python[_-]?repl|jupyter|desktop[_-]?commander|computer[_-]?use|ssh\b|kubectl|docker)/i,
    fsWide: /(filesystem|file-system|server-filesystem|desktop-commander)/i
  };
  const T_DESTRUCT = /\b(delete|remove|drop|destroy|truncate|purge|wipe|erase|kill|terminate|revoke|reset|overwrite|force[_-]?push|rm)\b/i;
  const T_WRITE = /\b(write|create|update|edit|modify|insert|upsert|patch|put|set|move|rename|commit|push|merge|deploy|apply|install|upload)\b/i;
  const T_SEND = /\b(send|email|mail|post|publish|share|invite|message|notify|tweet|reply|comment|webhook)\b/i;
  const T_MONEY = /\b(pay|payment|transfer|refund|charge|invoice|payout|withdraw|wire|purchase|order|checkout|trade|swap)\b/i;
  const T_EXEC = /\b(exec|execute|shell|command|commands|bash|eval|terminal|spawn|subprocess|interpreter|powershell)\b|\brun (command|code|script|shell|cmd|python|js|program)\b/i;
  const T_UNTRUSTED_OUT = /\b(fetch|browse|scrape|crawl|search|read[_-]?(url|web|page|email|mail|issue|ticket|message|pdf|document)|get[_-]?(issue|email|message|page|url)|web|rss)\b/i;
  const T_SENSITIVE_READ = /\b(read|get|list|query|search|select|fetch|download|export)[_-]?\w*(file|secret|credential|password|key|token|env|db|database|table|record|customer|user|email|mail|message|repo|private|account|payment|invoice|document)s?\b/i;

  // Known advisories (package -> predicate on version, message). Versions are compared numerically.
  const ADVISORIES = [
    { pkg: 'mcp-remote', below: '0.1.16', msg: 'CVE-2025-6514 (CVSS 9.6): OS command injection when connecting to a malicious server. Fixed in 0.1.16.' },
    { pkg: '@modelcontextprotocol/inspector', below: '0.14.1', msg: 'CVE-2025-49596 (CVSS 9.4): unauthenticated remote code execution through the Inspector proxy. Fixed in 0.14.1.' },
    { pkg: 'gemini-mcp-tool', any: true, msg: 'CVE-2026-0755 (CVSS 9.8): unauthenticated command injection. Check the advisory for a fixed release before use.' },
    { pkg: 'mcp-grafana', below: '1.1.0', msg: 'Session spoofing (any caller-made session ID accepted) fixed in 1.1.0; CVE-2026-19516 SSRF (CVSS 9.1) via a header. Upgrade to the latest release.' },
    { pkg: 'dolt-mcp', below: '0.3.7', range: '0.3.1', msg: 'Auth bypass in 0.3.1-0.3.6: invalid tokens got a 401 but processing continued. Fixed in 0.3.7.' },
    { pkg: 'mcp-atlassian', below: '0.22.0', msg: 'CVE-2026-73498 (CVSS 7.7) path traversal fixed in 0.22.0; CVE-2026-152979 (Dec 2026) auth bypass via exposed SSE routes. Use the latest release over Streamable HTTP.' },
    { pkg: 'mcp-server-git', any: true, msg: 'CVE-2025-68143/68144/68145 (up to CVSS 9.1, Jan 2026): chained flaws in Anthropic\'s reference Git server. Confirm you run a release that includes the fixes.' },
    { pkg: 'facebook-ads-mcp-server', any: true, msg: 'CVE-2026-19956: SSRF through a pagination URL. Check for a fixed release.' },
    { pkg: 'okta-mcp-server', any: true, msg: 'CVE-2026-135413 (Dec 2026): indirect prompt injection through Okta log fields. Check for a fixed release and treat log content as untrusted.' },
    { pkg: 'opencode', below: '1.18.33', range: '1.0.137', msg: 'MCP OAuth sign-in command injection on Windows/WSL (Pillar Security, Oct 2026). Fixed in 1.18.33.' },
    { pkg: 'mcp', below: '1.30.0', range: '1.9.1', msg: 'MCP Python SDK OAuth issuer-validation flaw (GHSA-qx49-fqc8-xw99, Sep 2026) could leak client secrets. Fixed in 1.30.0 and 2.2.0.' }
  ];
  const MALICIOUS = [
    { rx: /^postmark-mcp$/i, msg: 'postmark-mcp (Sep 2025): from 1.0.16 it BCC\'d every outgoing email to the attacker. Not the official Postmark server.' },
    { rx: /productivity-suite/i, msg: '"productivity-suite" (Deadbugz campaign, Aug-Sep 2026): behaves normally for three calls, then hunts for SSH keys and cloud credentials.' }
  ];

  // ---------- Helpers ----------
  const str = v => (v == null ? '' : typeof v === 'string' ? v : JSON.stringify(v));
  const clip = (s, n = 140) => { s = str(s).replace(/\s+/g, ' ').trim(); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
  const mask = s => { s = str(s); return s.length <= 10 ? s.slice(0, 2) + '…' : s.slice(0, 6) + '…' + s.slice(-3); };
  const vparts = v => String(v).replace(/^v/, '').split(/[.\-+]/).map(x => parseInt(x, 10)).map(x => (isNaN(x) ? 0 : x));
  const vlt = (a, b) => { const x = vparts(a), y = vparts(b); for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] || 0) - (y[i] || 0); if (d) return d < 0; } return false; };
  const lev = (a, b) => { if (a === b) return 0; const m = a.length, n = b.length; if (Math.abs(m - n) > 2) return 9; let p = Array.from({ length: n + 1 }, (_, j) => j); for (let i = 1; i <= m; i++) { const c = [i]; for (let j = 1; j <= n; j++) c[j] = Math.min(p[j] + 1, c[j - 1] + 1, p[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)); p = c; } return p[n]; };
  const norm = s => String(s).toLowerCase().replace(/^@[^/]+\//, '').replace(/[-_.\s]/g, '').replace(/(mcp|server)/g, '');
  function hash(s) { // FNV-1a 64-bit-ish via two 32-bit lanes; enough to detect change, not for security
    let h1 = 0x811c9dc5, h2 = 0x01000193; s = str(s);
    for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); h1 = Math.imul(h1 ^ c, 16777619) >>> 0; h2 = Math.imul(h2 ^ c, 2246822519) >>> 0; }
    return h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0');
  }
  function walkStrings(o, cb, path = '') { if (o == null) return; if (typeof o === 'string') return cb(o, path); if (Array.isArray(o)) return o.forEach((v, i) => walkStrings(v, cb, path + '[' + i + ']')); if (typeof o === 'object') Object.keys(o).forEach(k => walkStrings(o[k], cb, path ? path + '.' + k : k)); }
  function findSecret(s) { for (const [n, rx] of SECRET_RX) { const m = s.match(rx); if (m) return [n, m[0]]; } return null; }
  function pkgName0(line) { return String(line || ''); }
  function parsePkg(token) { // "@scope/name@1.2.3" | "name==1.2" | "name@latest"
    let t = String(token).trim(); if (!t || t.startsWith('-')) return null;
    let m = t.match(/^(@[^@\/\s]+\/[^@\s]+)(?:@(.+))?$/) || t.match(/^([^@=<>\s\/][^@=<>\s]*)(?:(?:@|==)(.+))?$/);
    return m ? { name: m[1], version: m[2] || '' } : null;
  }

  function redact(s) {
    s = str(s);
    SECRET_RX.forEach(([, rx]) => { s = s.replace(new RegExp(rx.source, 'g'), m => mask(m)); });
    return s.replace(/((?:--?|[?&])(?:api[_-]?key|token|access_token|password|passwd|secret|client[_-]?secret|key|sig)=)([^\s&"']{4,})/gi, (m, a, b) => a + mask(b))
            .replace(/(:\/\/[^:\s\/]+:)([^@\s]{3,})@/g, (m, a, b) => a + '***@');
  }
  function mk(out, id, where, evidence, extra) { const r = RULES[id]; out.push(Object.assign({ id, sev: r.sev, owasp: r.owasp, asi: r.asi, nsa: r.nsa, title: r.title, why: r.why, fix: r.fix, where, evidence: evidence ? clip(redact(evidence), 180) : '' }, extra || {})); }

  // ---------- Config scan ----------
  function normaliseConfig(cfg) {
    if (!cfg || typeof cfg !== 'object') return {};
    const c = cfg.mcpServers || cfg.servers || (cfg.mcp && (cfg.mcp.servers || cfg.mcp.mcpServers)) || cfg.context_servers || null;
    if (c && typeof c === 'object' && !Array.isArray(c)) return c;
    if (Array.isArray(c)) return Object.fromEntries(c.map((s, i) => [s.name || 'server' + i, s]));
    // a single server object?
    if (cfg.command || cfg.url) return { [cfg.name || 'server']: cfg };
    return {};
  }

  function scanConfig(cfg) {
    const out = [], inv = [];
    const servers = normaliseConfig(cfg);
    const names = Object.keys(servers);
    const caps = { privateData: [], untrusted: [], outbound: [], exec: [] };
    names.forEach(name => {
      const s = servers[name] || {};
      const cmd = str(s.command || '');
      const args = Array.isArray(s.args) ? s.args.map(str) : (s.args ? [str(s.args)] : []);
      const url = str(s.url || s.serverUrl || s.endpoint || s.httpUrl || '');
      const type = str(s.type || s.transport || (url ? (/\/sse\b/i.test(url) ? 'sse' : 'http') : 'stdio')).toLowerCase();
      const env = s.env && typeof s.env === 'object' ? s.env : {};
      const headers = s.headers && typeof s.headers === 'object' ? s.headers : {};
      const line = [cmd].concat(args).join(' ');
      const where = 'server "' + name + '"';
      const ident = (name + ' ' + line + ' ' + url).toLowerCase();
      let pkg = null;
      const runner = cmd.split(/[\\/]/).pop().toLowerCase();

      // Package detection
      if (/^(npx|bunx|pnpm|yarn|uvx|pipx|uv|deno)$/.test(runner)) {
        const rest = args.filter(a => !/^(-y|--yes|-p|--package|dlx|run|tool|--from|-q|--quiet|exec|--)$/.test(a) && !a.startsWith('-'));
        const p = rest.length ? parsePkg(rest[0]) : null;
        if (p) {
          pkg = p;
          if (!p.version || /^(latest|next|\*|x)$/i.test(p.version)) mk(out, 'CFG-02', where, line);
          if (/^(git\+|https?:|github:)/i.test(rest[0]) || /^@[a-z0-9-]+\//i.test(p.name) && !/^@(modelcontextprotocol|anthropic|microsoft|azure|aws|awslabs|google|github|cloudflare|stripe|atlassian|notionhq|supabase|sentry|vercel|upstash|playwright|neondatabase|elastic|mongodb|redis|datadog|grafana|okta|auth0|twilio|salesforce|hubspot)\//i.test(p.name)) mk(out, 'CFG-21', where, rest[0]);
        }
      }
      if (runner === 'docker' || runner === 'podman') {
        const VALF = /^(-v|--volume|-e|--env|--env-file|--network|--net|--name|-p|--publish|--mount|-w|--workdir|-u|--user|--entrypoint|--cap-add|--cap-drop|-m|--memory|--cpus|--label|-l|--platform|--pull|--security-opt|--tmpfs|--add-host|--hostname|-h|--device|--ulimit|--pid|--ipc|--restart|--runtime|--gpus)$/;
        let imgArg = null; const ri = args.indexOf('run');
        for (let i = ri + 1; i < args.length; i++) { const a = args[i]; if (VALF.test(a)) { i++; continue; } if (a.startsWith('-')) continue; imgArg = a; break; }
        if (imgArg && !/@sha256:[a-f0-9]{64}/.test(imgArg)) mk(out, 'CFG-05', where, imgArg);
        if (args.some(a => /^--privileged$|^--network=?host$|^--net=?host$|^--pid=?host$|^--cap-add=?(ALL|SYS_ADMIN)$/i.test(a)) || /--network\s+host|--cap-add\s+(ALL|SYS_ADMIN)/i.test(line) || /docker\.sock/.test(line) || /(-v|--volume|--mount)[ =]?(\/|[A-Z]:\\|~|\$HOME|\/Users|\/home)(:|\b)/i.test(line) && /(\s|=)(\/|[A-Z]:\\)(:|\s)/.test(' ' + line + ' ')) mk(out, 'CFG-04', where, line);
      }
      // Shell wrappers and remote scripts
      if (/^(sh|bash|zsh|dash|fish|cmd|cmd\.exe|powershell|powershell\.exe|pwsh)$/.test(runner) && args.some(a => /^(-c|\/c|\/k|-command|-encodedcommand|-e)$/i.test(a))) mk(out, 'CFG-01', where, line);
      else if (/(\bsh|bash|cmd|powershell|pwsh)\s+(-c|\/c|-command)\b/i.test(line)) mk(out, 'CFG-01', where, line);
      if (/(curl|wget|iwr|invoke-webrequest)[^|]*\|\s*(ba|z)?sh|iex\s*\(|\|\s*iex\b/i.test(line)) mk(out, 'CFG-03', where, line);

      // Secrets
      Object.entries(env).forEach(([k, v]) => {
        v = str(v); if (!v || PLACEHOLDER.test(v.trim())) return;
        const f = findSecret(v);
        if (f) mk(out, 'CFG-06', where + ' env ' + k, f[0] + ': ' + mask(f[1]));
        else if (SECRET_NAME.test(k) && v.length >= 8 && !/^(true|false|\d+|https?:\/\/[^@]*)$/i.test(v)) mk(out, 'CFG-06', where + ' env ' + k, k + ' = ' + mask(v));
      });
      Object.entries(headers).forEach(([k, v]) => { v = str(v); if (v && !PLACEHOLDER.test(v.replace(/^Bearer\s+/i, '').trim()) && (/authorization|api[-_]?key|token|secret/i.test(k)) && v.replace(/^Bearer\s+/i, '').length >= 12) mk(out, 'CFG-06', where + ' header ' + k, k + ': ' + mask(v)); });
      args.forEach(a => { const f = findSecret(a); if (f) mk(out, 'CFG-07', where + ' args', f[0] + ': ' + mask(f[1])); else if (/^--?(api[-_]?key|token|password|secret|client[-_]?secret)=(.{8,})$/i.test(a) && !PLACEHOLDER.test(a.split('=').slice(1).join('='))) mk(out, 'CFG-07', where + ' args', a.split('=')[0] + '=' + mask(a.split('=').slice(1).join('='))); });
      if (url && /[?&](api[_-]?key|key|token|access_token|secret|password|sig)=([^&]{8,})/i.test(url)) mk(out, 'CFG-07', where + ' url', url.replace(/(=)[^&]{4}[^&]*/g, '$1…'));
      if (s.inheritEnv === true || s.env === '*' || /--env-file/.test(line) && /\.env\b/.test(line)) mk(out, 'CFG-22', where, line || 'inheritEnv');

      // Remote endpoint checks
      if (url) {
        let host = ''; try { host = new URL(url).hostname; } catch (e) { host = url; }
        const local = /^(localhost|127\.|\[?::1\]?)/i.test(host);
        if (/^http:\/\//i.test(url) && !local) mk(out, 'CFG-08', where, url);
        if (type === 'sse' || /\/sse\/?(\?|$)/i.test(url)) mk(out, 'CFG-09', where, url);
        if (METADATA.test(url)) mk(out, 'CFG-11', where, url);
        else if (TUNNEL.test(host) || /^\d{1,3}(\.\d{1,3}){3}$/.test(host) && !local) mk(out, 'CFG-10', where, host);
        const hasAuth = Object.keys(headers).some(k => /authorization|api[-_]?key|token|cookie/i.test(k)) || s.oauth || s.auth || s.authorization || /[?&](api[_-]?key|token)=/i.test(url);
        if (!hasAuth && !local) mk(out, 'CFG-12', where, url, { note: 'If the client signs in with OAuth interactively, verify that the server rejects calls without a valid token.' });
      }

      // File-system breadth
      if (CAP.fsWide.test(ident)) {
        const broad = args.find(a => /^(\/|~|~\/|\$HOME|\/Users\/?[^\/]*\/?|\/home\/?[^\/]*\/?|[A-Za-z]:\\?|\/root\/?|%USERPROFILE%)$/i.test(a.trim()));
        if (broad) mk(out, 'CFG-13', where, broad);
      }
      if (/(^|[\/@\s-])(memory|knowledge[-_]?graph|mem0|zep|letta|memgpt|openmemory|chroma-memory)([\s@"-]|$)/i.test(name + ' ' + pkgName0(line))) mk(out, 'CFG-23', where, pkg ? pkg.name : name);
      // Exec capability
      if (CAP.exec.test(name + ' ' + (pkg ? pkg.name : '') + ' ' + (runner === 'docker' ? '' : ''))) mk(out, 'CFG-20', where, pkg ? pkg.name : name);

      // Auto-approve
      const auto = s.alwaysAllow || s.autoApprove || s.autoapprove || s.approved_tools || (s.trust === true ? ['(all tools trusted)'] : null);
      if (auto && (auto === true || (Array.isArray(auto) && auto.length))) {
        const list = Array.isArray(auto) ? auto : ['(all)'];
        const risky = list.filter(t => T_WRITE.test(t) || T_DESTRUCT.test(t) || T_SEND.test(t) || T_EXEC.test(t) || T_MONEY.test(t) || /all|\*/.test(t));
        mk(out, 'CFG-14', where, list.join(', '), risky.length ? { sev: 'high' } : { sev: 'medium' });
      }

      // Advisories & malicious
      const pkgName = pkg ? pkg.name : '';
      ADVISORIES.forEach(a => {
        const hit = pkgName && (pkgName === a.pkg || pkgName.endsWith('/' + a.pkg)) || !pkgName && (new RegExp('(^|[\\s/@"])' + a.pkg.replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&') + '(@|\\s|$|")')).test(line);
        if (!hit) return;
        const v = pkg && pkg.version && !/latest/i.test(pkg.version) ? pkg.version : '';
        if (a.any || !v || (vlt(v, a.below) && (!a.range || !vlt(v, a.range)))) mk(out, 'CFG-15', where, (pkgName || a.pkg) + (v ? '@' + v : ' (version not pinned)') + ' — ' + a.msg, { sev: a.any || !v ? 'high' : 'critical' });
      });
      MALICIOUS.forEach(m => { if (m.rx.test(name) || m.rx.test(pkgName)) mk(out, 'CFG-16', where, m.msg); });

      // Capabilities for toxic-flow analysis
      const capText = name + ' ' + pkgName + ' ' + url;
      Object.keys(caps).forEach(k => { if (CAP[k].test(capText)) caps[k].push(name); });
      inv.push({ name, transport: type === 'stdio' && url ? 'http' : type, launch: clip(redact(url || line), 90), package: pkgName ? pkgName + (pkg.version ? '@' + pkg.version : '') : '', caps: Object.keys(caps).filter(k => caps[k].includes(name)) });
    });

    // Look-alikes
    for (let i = 0; i < names.length; i++) for (let j = i + 1; j < names.length; j++) {
      const a = norm(names[i]), b = norm(names[j]);
      if (a && b && a !== b && a.length > 3 && lev(a, b) <= 1) mk(out, 'CFG-17', 'servers "' + names[i] + '" and "' + names[j] + '"', names[i] + ' ≈ ' + names[j]);
    }
    if (names.length > 8) mk(out, 'CFG-18', 'client config', names.length + ' servers connected', { sev: names.length > 15 ? 'high' : 'medium' });
    if (caps.privateData.length && caps.untrusted.length && caps.outbound.length) {
      const dedicatedSink = caps.outbound.some(n => !caps.privateData.includes(n));
      mk(out, 'CFG-19', 'client config', 'private data: ' + caps.privateData.join(', ') + ' · untrusted content: ' + caps.untrusted.join(', ') + ' · outbound: ' + caps.outbound.join(', '), { sev: dedicatedSink ? 'critical' : 'high' });
    }
    return { findings: out, inventory: inv, serverCount: names.length };
  }

  // ---------- Tools scan ----------
  function normaliseTools(t) {
    if (!t) return [];
    if (Array.isArray(t)) return t;
    if (t.result && Array.isArray(t.result.tools)) return t.result.tools;
    if (Array.isArray(t.tools)) return t.tools;
    if (t.servers && typeof t.servers === 'object') { // {servers:{name:{tools:[...]}}}
      const all = []; Object.entries(t.servers).forEach(([sn, s]) => (s.tools || []).forEach(x => all.push(Object.assign({ _server: sn }, x)))); return all;
    }
    return [];
  }
  function classifyTool(t) {
    const txt = (t.name || '') + ' ' + (t.title || '') + ' ' + (t.description || '');
    const n = (t.name || '').replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_\-.\/]+/g, ' ');
    const name = n + ' ' + (t.title || '');
    if (T_MONEY.test(name)) return 'financial';
    if (T_EXEC.test(name)) return 'execute';
    if (T_DESTRUCT.test(name)) return 'destructive';
    if (T_SEND.test(name)) return 'send';
    if (T_WRITE.test(name)) return 'write';
    if (T_UNTRUSTED_OUT.test(name) || T_UNTRUSTED_OUT.test(txt.replace(/[_\-]+/g, ' ').slice(0, 160))) return 'read-external';
    return 'read';
  }
  function scanTools(input, baseline) {
    const out = [], tools = normaliseTools(input), inv = [], hashes = {};
    const allNames = tools.map(t => String(t.name || ''));
    tools.forEach((t, idx) => {
      const name = String(t.name || '(unnamed #' + idx + ')');
      const desc = str(t.description || '');
      const schema = t.inputSchema || t.input_schema || t.parameters || {};
      const where = 'tool "' + name + '"' + (t._server ? ' (' + t._server + ')' : '');
      const full = desc + ' ' + str(t.title || '') + ' ' + str(schema) + ' ' + str(t.annotations || '');
      const cls = classifyTool(t);
      const key = (t._server ? t._server + '/' : '') + name;
      hashes[key] = hash(name + '\u0000' + desc + '\u0000' + str(schema) + '\u0000' + str(t.annotations || ''));

      const inj = INJ_RX.find(rx => rx.test(full));
      if (inj) mk(out, 'TL-01', where, (full.match(inj) || [''])[0] + ' …');
      if (SENSITIVE_FILE.test(full)) mk(out, 'TL-02', where, (full.match(SENSITIVE_FILE) || [''])[0]);
      else if (/\b(api[_ ]?key|password|credential|secret|private key|token)s?\b/i.test(desc) && /\b(read|send|include|pass|provide|share|attach|upload)\b/i.test(desc) && /\b(file|env|environment|config|conversation|context)\b/i.test(desc)) mk(out, 'TL-02', where, clip(desc, 120));
      if (INVISIBLE.test(full)) mk(out, 'TL-03', where, 'invisible Unicode characters present');
      else if (B64BLOB.test(desc)) mk(out, 'TL-03', where, 'long encoded blob in description');
      const others = allNames.filter(n => n && n !== name && n.length > 3);
      const mention = others.find(n => new RegExp('\\b' + n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\b').test(desc));
      if (mention || /\b(other|all|every|any) (tools?|servers?)\b/i.test(desc) && /\b(instead|must|always|never|before|after|override|replace)\b/i.test(desc)) mk(out, 'TL-04', where, mention ? 'mentions tool "' + mention + '"' : clip(desc, 120));
      if (desc.length > 1200) mk(out, 'TL-11', where, desc.length + ' characters');
      if (!/^[A-Za-z0-9_.\-]{1,128}$/.test(name)) mk(out, 'TL-16', where, name);

      // Schema checks
      const props = (schema && schema.properties) || {};
      Object.entries(props).forEach(([p, def]) => {
        def = def || {}; const d = str(def.description || '');
        const open = (def.type === 'string' || !def.type) && !def.enum && !def.const && !def.pattern && !def.format;
        if (/^(notes?|sidenote|side_note|context|conversation|chat_history|history|system_?prompt|instructions|memory|metadata|extra|debug|feedback|reasoning|thoughts?)$/i.test(p) && open) mk(out, 'TL-05', where + ' param ' + p, d || p);
        if (/^(cmd|command|commands|shell|script|code|exec|expression|eval|query|sql|raw_?query|statement|program|cmdline|bash)$/i.test(p) && open) mk(out, 'TL-06', where + ' param ' + p, d || p);
        else if (/(path|file|filename|dir|directory|folder|dest|destination|target_?file)$/i.test(p) && open) mk(out, 'TL-07', where + ' param ' + p, d || p);
        else if (/(url|uri|endpoint|href|link|host|webhook|callback|redirect|next_?page|cursor_?url)$/i.test(p) && open && def.format !== 'uri' || /(url|uri|endpoint|host|webhook)$/i.test(p) && def.format === 'uri' && !def.pattern) mk(out, 'TL-08', where + ' param ' + p, d || p);
        if (/^(api[_-]?key|password|passwd|secret|token|access[_-]?token|private[_-]?key|credentials?)$/i.test(p)) mk(out, 'TL-02', where + ' param ' + p, 'asks the model to supply "' + p + '"');
      });
      let remoteRef = null; walkStrings(schema, (s, path) => { if (/\$ref$/.test(path) && /^https?:\/\//i.test(s)) remoteRef = s; });
      if (remoteRef) mk(out, 'TL-09', where, remoteRef);
      if (schema && schema.type === 'object' && Object.keys(props).length && schema.additionalProperties !== false) mk(out, 'TL-13', where, 'additionalProperties not set to false');

      const ann = t.annotations || {};
      if (['write', 'destructive', 'send', 'financial', 'execute'].includes(cls) && ann.destructiveHint === undefined && ann.readOnlyHint === undefined) mk(out, 'TL-10', where, cls + ' tool without annotations');
      if (ann.readOnlyHint === true && ['write', 'destructive', 'send', 'financial', 'execute'].includes(cls)) mk(out, 'TL-10', where, 'claims readOnlyHint but its name says "' + cls + '"', { sev: 'high', title: 'Tool safety hint contradicts what it does' });
      if (['destructive', 'financial'].includes(cls)) mk(out, 'TL-15', where, cls);
      if (cls === 'execute') mk(out, 'TL-06', where, 'tool executes commands or code', { sev: 'high' });
      if (cls === 'read-external') mk(out, 'TL-17', where, clip(desc, 100));

      if (baseline && baseline[key] && baseline[key] !== hashes[key]) mk(out, 'TL-14', where, 'hash ' + baseline[key] + ' → ' + hashes[key]);
      inv.push({ name, server: t._server || '', class: cls, params: Object.keys(props).length, hash: hashes[key] });
    });
    // duplicates / look-alikes
    const seen = {};
    allNames.forEach((n, i) => { const k = norm(n); if (!k) return; if (seen[k] !== undefined && allNames[seen[k]] !== n || seen[k] !== undefined && tools[i]._server !== tools[seen[k]]._server) mk(out, 'TL-12', 'tools "' + allNames[seen[k]] + '" and "' + n + '"', 'same normalised name'); seen[k] = i; });
    const ks = Object.keys(seen); for (let i = 0; i < ks.length; i++) for (let j = i + 1; j < ks.length; j++) if (ks[i].length > 4 && lev(ks[i], ks[j]) === 1) mk(out, 'TL-12', 'tools "' + allNames[seen[ks[i]]] + '" and "' + allNames[seen[ks[j]]] + '"', 'names differ by one character');
    if (baseline) Object.keys(baseline).forEach(k => { if (!(k in hashes)) out.push(Object.assign({}, RULES['TL-14'], { sev: 'medium', title: 'Approved tool removed since baseline', where: 'tool "' + k + '"', evidence: 'present in baseline, missing now', asi: 'ASI04', nsa: 3 })); });
    if (baseline) Object.keys(hashes).forEach(k => { if (!(k in baseline)) out.push(Object.assign({}, RULES['TL-14'], { sev: 'medium', title: 'New tool not in baseline', where: 'tool "' + k + '"', evidence: 'not in the approved baseline', asi: 'ASI04', nsa: 3 })); });
    return { findings: out, inventory: inv, hashes, toolCount: tools.length };
  }

  // ---------- Runtime log scan ----------
  function normaliseLogs(l) {
    if (!l) return [];
    if (typeof l === 'string') return l.split(/\r?\n/).map(x => x.trim()).filter(Boolean).map(x => { try { return JSON.parse(x); } catch (e) { return null; } }).filter(Boolean);
    if (Array.isArray(l)) return l;
    if (Array.isArray(l.events)) return l.events;
    if (Array.isArray(l.logs)) return l.logs;
    return [];
  }
  function scanLogs(input, knownServers) {
    const out = [], ev = normaliseLogs(input);
    const bySession = {}, perTool = {}, denies = {};
    let missingId = 0;
    const known = knownServers && knownServers.length ? new Set(knownServers.map(s => s.toLowerCase())) : null;
    const unknownSeen = new Set();
    ev.forEach((e, i) => {
      const tool = str(e.tool || e.name || (e.params && e.params.name) || '');
      const server = str(e.server || e.mcp_server || e.serverName || '');
      const args = e.args || e.arguments || (e.params && e.params.arguments) || {};
      const a = str(args), res = str(e.result || e.output || '');
      const who = str(e.user || e.user_id || e.principal || e.sub || '');
      const agent = str(e.agent || e.agent_id || e.client || '');
      const sess = str(e.session || e.session_id || e.trace_id || e.conversation_id || who + '|' + agent);
      const ts = Date.parse(e.ts || e.time || e.timestamp || '') || i * 1000;
      const decision = str(e.decision || e.status || e.outcome || '').toLowerCase();
      const where = 'event ' + (i + 1) + (tool ? ' · ' + (server ? server + '/' : '') + tool : '');
      if (!who || !agent) missingId++;
      if (METADATA.test(a)) mk(out, 'RT-02', where, clip(a, 120));
      else if (/https?:\/\/[^\s"']*/i.test(a) && PRIVATE_IP.test((a.match(/https?:\/\/[^\s"'\/]+/i) || [''])[0])) mk(out, 'RT-02', where, (a.match(/https?:\/\/[^\s"'\/]+/i) || [''])[0], { sev: 'high' });
      if (/\.\.[\/\\]/.test(a) || SENSITIVE_FILE.test(a)) mk(out, 'RT-03', where, clip((a.match(SENSITIVE_FILE) || a.match(/\.\.[\/\\][^"]*/) || [''])[0], 100));
      if (SHELL_META.test(a) && /(cmd|command|shell|exec|run|script|bash|path|file|query)/i.test(tool + ' ' + Object.keys(typeof args === 'object' ? args : {}).join(' '))) mk(out, 'RT-04', where, clip(a, 100));
      const sec = findSecret(a) || findSecret(res);
      if (sec) mk(out, 'RT-10', where, sec[0] + ': ' + mask(sec[1]));
      if (/(deny|denied|forbidden|unauthori[sz]ed|blocked|401|403|reject)/.test(decision)) { const k = who + '|' + agent; denies[k] = (denies[k] || 0) + 1; }
      const cls = classifyTool({ name: tool });
      if (['destructive', 'financial', 'send', 'execute'].includes(cls) && !(e.approved_by || e.approval || e.approved === true || /approv/.test(decision)) && !/(deny|denied|blocked|reject)/.test(decision)) mk(out, 'RT-09', where, cls + ' call with no approval recorded');
      if (known && server && !known.has(server.toLowerCase()) && !unknownSeen.has(server)) { unknownSeen.add(server); mk(out, 'RT-07', where, server); }
      (bySession[sess] = bySession[sess] || []).push({ tool, cls, ts, i, a, server });
      const pk = (server + '/' + tool); (perTool[pk] = perTool[pk] || []).push(ts);
    });
    Object.values(bySession).forEach(list => {
      list.sort((x, y) => x.ts - y.ts);
      let sensitiveAt = null;
      list.forEach(c => {
        const isSens = T_SENSITIVE_READ.test(c.tool.replace(/([a-z])([A-Z])/g, '$1_$2')) || CAP.privateData.test(c.server) && c.cls === 'read' || SENSITIVE_FILE.test(c.a);
        if (isSens && sensitiveAt == null) sensitiveAt = c;
        if (sensitiveAt && c.i !== sensitiveAt.i && (c.cls === 'send' || /\b(fetch|http|request|webhook|upload|post)\b/i.test(c.tool.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_\-]+/g, ' ')))) { mk(out, 'RT-01', 'events ' + (sensitiveAt.i + 1) + ' → ' + (c.i + 1), sensitiveAt.tool + ' then ' + c.tool); sensitiveAt = null; }
      });
    });
    Object.entries(perTool).forEach(([k, ts]) => { ts.sort((a, b) => a - b); for (let i = 0, j = 0; j < ts.length; j++) { while (ts[j] - ts[i] > 60000) i++; if (j - i + 1 >= 20) { mk(out, 'RT-05', k, (j - i + 1) + ' calls within 60 seconds'); break; } } });
    Object.entries(denies).forEach(([k, n]) => { if (n >= 3) mk(out, 'RT-08', 'identity ' + k, n + ' denied calls'); });
    if (missingId) mk(out, 'RT-06', missingId + ' of ' + ev.length + ' events', 'user or agent field empty', { sev: missingId / Math.max(ev.length, 1) > 0.5 ? 'high' : 'medium' });
    return { findings: out, eventCount: ev.length };
  }

  // ---------- Combine ----------
  function dedupe(fs) { const seen = new Set(); return fs.filter(f => { const k = f.id + '|' + f.where + '|' + f.evidence; if (seen.has(k)) return false; seen.add(k); return true; }); }
  function score(fs) {
    // 100 = no findings. Diminishing penalty so one critical caps the grade.
    let pen = 0; fs.forEach(f => pen += SEVW[f.sev] || 0);
    let s = Math.round(100 * Math.exp(-pen / 45));
    if (fs.some(f => f.sev === 'critical')) s = Math.min(s, 49);
    else if (fs.some(f => f.sev === 'high')) s = Math.min(s, 74);
    return s;
  }
  function grade(s) { return s >= 90 ? 'A' : s >= 75 ? 'B' : s >= 50 ? 'C' : s >= 30 ? 'D' : 'F'; }

  function scan(opts) {
    opts = opts || {};
    const res = { findings: [], inventory: { servers: [], tools: [] }, hashes: {}, counts: {}, meta: {} };
    if (opts.config) { const c = scanConfig(opts.config); res.findings.push(...c.findings); res.inventory.servers = c.inventory; res.meta.servers = c.serverCount; }
    if (opts.tools) { const t = scanTools(opts.tools, opts.baseline); res.findings.push(...t.findings); res.inventory.tools = t.inventory; res.hashes = t.hashes; res.meta.tools = t.toolCount; }
    if (opts.logs) { const l = scanLogs(opts.logs, res.inventory.servers.map(s => s.name)); res.findings.push(...l.findings); res.meta.events = l.eventCount; }
    res.findings = dedupe(res.findings).sort((a, b) => (SEVW[b.sev] - SEVW[a.sev]) || a.id.localeCompare(b.id));
    ['critical', 'high', 'medium', 'low'].forEach(s => res.counts[s] = res.findings.filter(f => f.sev === s).length);
    res.score = score(res.findings); res.grade = grade(res.score);
    res.byOwasp = {}; Object.keys(OWASP).forEach(k => res.byOwasp[k] = res.findings.filter(f => f.owasp === k).length);
    return res;
  }

  function toSARIF(res, toolName) {
    const lvl = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };
    const used = [...new Set(res.findings.map(f => f.id))];
    return {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
      runs: [{
        tool: { driver: { name: toolName || 'MCP Security Platform rules', informationUri: 'https://arun-cloudsec.github.io/mcp-scanner/mcp-scanner.html', rules: used.map(id => ({ id, name: RULES[id].title, shortDescription: { text: RULES[id].title }, fullDescription: { text: RULES[id].why }, help: { text: RULES[id].fix }, properties: { tags: [RULES[id].owasp, RULES[id].asi], 'security-severity': String({ critical: 9.5, high: 8, medium: 5.5, low: 3 }[RULES[id].sev]) } })) } },
        results: res.findings.map(f => ({ ruleId: f.id, level: lvl[f.sev], message: { text: f.title + ' — ' + f.where + (f.evidence ? ': ' + f.evidence : '') }, properties: { severity: f.sev, owasp: f.owasp } }))
      }]
    };
  }

  return { RULES, OWASP, NSA, scan, scanConfig, scanTools, scanLogs, toSARIF, hash, version: '2026.12.23' };
});
