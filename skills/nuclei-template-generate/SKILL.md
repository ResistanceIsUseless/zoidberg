---
name: nuclei-template-generate
description: Generate a nuclei YAML template from a vulnerability description
tools_required: []
---

# Nuclei Template Generation

Given a vulnerability description (from a finding, CVE, or manual analysis), generate a valid nuclei YAML template:

## Template Structure

```yaml
id: <kebab-case-id>
info:
  name: <descriptive name>
  author: zoidberg
  severity: <critical|high|medium|low|info>
  description: <what this detects>
  reference:
    - <CVE or advisory URL>
  tags: <comma-separated tags>

http:
  - method: GET  # or POST, PUT, etc.
    path:
      - "{{BaseURL}}/path"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
      - type: word
        words:
          - "indicator string"
```

## Guidelines

- Use specific matchers — avoid matching on generic strings that cause false positives
- Include negative matchers where needed to reduce false positives
- Set appropriate severity based on actual impact
- Add `tags` for categorization (e.g., cve, xss, sqli, misconfig)
- For authenticated checks, use `cookie` or `header` in the request
- Test the template logic mentally: would this match only the vulnerability, or also benign pages?
- Output valid YAML that can be saved directly as a `.yaml` file and run with `nuclei -t`
