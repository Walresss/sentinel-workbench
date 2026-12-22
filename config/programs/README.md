# Programme files

A file `<slug>.yaml` here can be loaded with `sentinel.cli program-import`. None is shipped, because the rules of a bug bounty programme change and must be read on the official page by you. You can also enter them in the interface under **Programmes**, which is easier.

```yaml
schema_version: 1
program:
  slug: example            # the file name without .yaml
  name: Example bug bounty
  operator: Example Labs
  platform: self_hosted
policy:
  source_url: "https://example.org/security"
  source_version: null
  checked_at: "2026-12-22T10:00:00Z"   # when you read the page; importable for 7 days
  valid_until: "2027-01-21T10:00:00Z"
  # ... the remaining fields are defined in backend/src/sentinel/scope/programs.py
```

Use your own words, leave out reward amounts, and do not copy the page. An imported version permits nothing until a second account approves it.
