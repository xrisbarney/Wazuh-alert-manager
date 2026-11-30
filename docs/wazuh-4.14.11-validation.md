# Wazuh 4.14.11 (OpenSearch Dashboards 2.19.7): why no artifact is built

**Status:** 4.14.11 is a known upstream release that this plugin deliberately
does not target. `install.sh` refuses to install on a 2.19.7 dashboard, and CI
builds no `wazuhAlertManager-2.19.7.zip`. Stay on Wazuh 4.14.10 or earlier until
this is resolved upstream.

## What changed upstream

Wazuh 4.14.11 bumped `joi` from `^14.3.1` to `^18.2.1` in the dashboard fork's
root `package.json` and rewrote `packages/osd-config-schema` to match. In
4.14.10, that package was byte-identical to upstream OpenSearch Dashboards
2.19.0; the divergence is specific to Wazuh's fork.

The rewrite registers a joi extension rule for the package's custom validators:

```js
// packages/osd-config-schema/src/internals/index.ts @ v4.14.11
const customRule = {
  method(this, validator) {
    return this.$_addRule({ name: 'osdCustom', args: { validator } });
  },
  // ...
};
const extensions = [{ type: 'any', rules: { osdCustom: customRule } }];
```

The rule is **not declared `multi: true`**. From joi 16 onwards a non-multi rule
is single-instance, and adding it again removes the previous one
(`joi/lib/base.js`: `if (!definition.multi) { obj._ruleRemove(rule.name, { clone: false }); … }`).

`StringType` chains three of those rules onto one schema — the "is it a string"
check, then `minLength`, then `maxLength` — so only the **last** one survives.

## What that does to validation

Verified against the real v4.14.11 sources compiled against joi 18.3.2:

```
schema.string({minLength:1, maxLength:8}).getSchema().describe().rules
  → [ { "name": "osdCustom", "args": {} } ]        // one rule, three were chained
```

| Declaration | 2.19.6 | 2.19.7 |
|---|---|---|
| `string({minLength:1, maxLength:8}).validate('')` | throws | **returns `''`** |
| `string({minLength:1, maxLength:8}).validate(42)` | throws | **returns `42`** |
| `string({minLength:1, maxLength:8}).validate({a:1})` | throws | **returns `{a:1}`** |
| `string({maxLength:8}).validate(42)` | throws | **returns `42`** |
| `string({minLength:1}).validate(42)` | throws | **returns `42`** |
| `arrayOf(string({minLength:1,maxLength:5})).validate([{}])` | throws | **returns `[{}]`** |

In short: a bounded string field stops checking that the value is a string, and
a `minLength` paired with a `maxLength` stops being enforced. The `maxLength`
cap itself still holds, so this is not a size or denial-of-service exposure.

**What is unaffected**, also verified rather than assumed: unknown keys are
still rejected, missing required keys are still rejected, and enums
(`oneOf` of literals), number bounds, array sizes, booleans and the bare
`string()` type check all still reject bad input. There is no mass-assignment
or parameter-smuggling path, and the plugin's index write guard
(`assertManagedWriteTarget`) is untouched and independent of this.

The practical consequence on an affected build is type confusion: a JSON
number, boolean, array or object reaching a handler that expects a string, and
empty strings passing `minLength: 1` fields. Expect 500s and
`mapper_parsing_exception`, plus empty-titled records, rather than a privilege
or data-isolation failure.

## Why the plugin refuses rather than ships anyway

Request validation is one of this plugin's stated security properties (see
[SECURITY.md](../SECURITY.md)). An artifact whose validation is quietly weaker
than every other artifact we publish would make that statement untrue on one
platform, with nothing in the UI to signal it. Refusing to install is the
honest failure mode.

## How it was found

The 3.0 line's test suite asserts that route schemas reject bad input. Building
it against 2.19.7 failed 13 of those assertions across 9 suites. The 2.0 line
has no such assertions, so the same defect passed CI unnoticed there — which is
the argument for keeping them.

## Reproducing it

```bash
git clone --branch v4.14.11 --depth 1 https://github.com/wazuh/wazuh-dashboard
cd wazuh-dashboard && yarn osd bootstrap
node -e "const {schema}=require('@osd/config-schema');
  console.log(JSON.stringify(schema.string({minLength:1,maxLength:8}).getSchema().describe().rules));
  console.log(JSON.stringify(schema.string({minLength:1,maxLength:8}).validate({a:1})));"
```

Expected on a fixed build: three rules, and the second line throws.

## The upstream fix

Either declare the rule `multi: true`:

```js
const extensions = [{ type: 'any', rules: { osdCustom: { ...customRule, multi: true } } }];
```

…or have `string_type.ts` compose its type, `minLength` and `maxLength` checks
into a single validator registered under one rule name.

A second, lower-severity divergence in the same rewrite:
`src/types/object_type.ts` now passes `stripUnknown: unknowns === 'ignore'` as a
boolean, which in joi 18 strips array items as well as object keys, where
4.14.10 passed the object-scoped `{ objects: … }`. No schema in this plugin uses
`unknowns: 'ignore'`, so it is inert here, but it is a silent behaviour change
for anyone who does.

## When this is lifted

When a Wazuh dashboard release restores the chained checks, the `blocked` entry
in `supported-wazuh-versions.json` is removed, the OSD version goes back into
`install.sh` and the release matrix, and the 13 assertions pass again on that
target. `scripts/check-supported-versions.js` enforces the current state in both
directions: it fails if a blocked target appears in the installer or the release
matrix, and it fails if an upstream release is missing from the declaration
altogether.
