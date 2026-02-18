# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Karna, please report it responsibly.

**DO NOT** create a public GitHub issue for security vulnerabilities.

### How to Report

1. Email: chakravarthy.ananth97@gmail.com
2. Subject: `[SECURITY] Karna - <brief description>`
3. Include:
   - Description of the vulnerability
   - Steps to reproduce
   - Impact assessment
   - Suggested fix (if any)

### Response Timeline

- **Acknowledgment**: Within 48 hours
- **Assessment**: Within 7 days
- **Fix**: Within 30 days for critical issues

## Security Principles

Karna follows these secure coding principles:

### Input Validation
- All YAML input parsed with `yaml.safe_load()` (prevents arbitrary code execution)
- All string inputs sanitized (null bytes, control characters removed)
- Input size limits enforced (1MB for YAML, 50K chars for text)
- Pydantic schema validation on all data structures

### Dependencies
- Only well-maintained, audited open-source libraries
- No eval(), exec(), or dynamic code execution
- No pickle or unsafe deserialization
- Regular dependency updates via automated tooling

### Secrets Management
- No hardcoded credentials or API keys
- Environment variable configuration with KARNA_ prefix
- .env files excluded from version control
- NVD API key is optional and never logged

### Output Safety
- HTML output uses `html.escape()` for all user-derived content
- No raw HTML injection from LLM responses
- Report filenames sanitized to prevent path traversal
- Output directories created with appropriate permissions

### Network Security
- All external API calls use HTTPS with certificate verification
- httpx client configured with `verify=True`
- Request timeouts enforced
- No arbitrary URL fetching from user input

### LLM Safety
- LLM outputs treated as untrusted — JSON parsed with strict validation
- No execution of LLM-generated code
- Prompt injection mitigated through structured output requirements
- All LLM responses bounded by length limits
