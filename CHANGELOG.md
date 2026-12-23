# Changelog

## Unreleased

**What the words say is now what it does**
- The README, the web page and every message say that nothing is created in a cloud
- Claims that had no code behind them are gone: roles, sign-in, remote state, constant drift detection, other vaults

**Mended**
- What was taken out of a template is now taken out of the state. It was planned every time and never done
- The scan sees a password written in a template, and a security group open on every port. It missed both
- The rules of a policy file are checked. They were read and then ignored
- The default of a variable is used without `--var`, and a number stays a number
- A change to a name or a tag counts as a change, and a field that cannot be changed in place means the resource is replaced
- `validate` compares a template with the fields of its types. It found a mistake in two of our own templates, now corrected
- A key given twice in a template is refused, where the first one used to disappear without a word
- Without a key, the vault lost its secrets at the next start. It now asks for a key

**Changed**
- The state is plain JSON without a key, and AES-256-GCM with one. Files of the first version are still read
- The clauses are from CIS AWS 7.1, CIS Kubernetes 2.1, NIST SP 800-53 Rev. 5 and PCI DSS 4.0.1
- The web page uses the API, needs nothing from the internet, starts with an example that is wrong on purpose, and can be read on a phone
- The web page is white with one blue, the file on one side and what it says on the other, and red is kept for what is critical or high
- A template that cannot be read is explained by its line and column
- The API listens on this machine only, and no longer writes to the vault
- `compliance` ends with 1 when a rule is not met
- New: `destroy`, `vault`, `key`, `serve`

## 1.0.0, 8 March 2026

The first version: templates, the order of resources, a plan, the state and its versions, the scan, the compliance rules, the command line, the API and the web page.
