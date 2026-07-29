# Compatibility and Migration

## When This Guide Applies

Use this secondary guide only when an existing disposable TestIdP data
directory was created by an older release or contains older hand-written
fields. New installations should use the generated files, the
[configuration guide](configuration.md), and the
[SAML integration guide](saml.md).

TestIdP accepts the supported older inputs below so operators can load them
and save them through the current admin portal. Archived development
specifications are project provenance, not operator guidance, and may
describe incorrect or nonfunctional behavior.

Back up the complete data directory before rewriting old test state. Check
`data/logs/debug.log` after startup or Reload: invalid records are ignored,
and an invalid SP is disabled without preventing other valid SPs from
loading.

## Older Users Rows

The current `[users]` row begins with Name Identifier and includes UPN:

```text
name-identifier | username | plaintext-password | display-name | email |
upn | comma-separated-groups | <custom claims in [claims] order> |
entry-comment
```

For migration, the parser also accepts the older row that begins with
username and has no UPN column. It synthesizes Name Identifier from username.
It synthesizes UPN from email, or from username when email is blank.

The next validated admin write emits the current Name-Identifier-first
layout. Name Identifier and UPN are mandatory when authoring current rows.

## Older Service Provider Release Fields

Current SP files use ordered `[[attribute_mappings]]` rows. An older
`released_attributes` selection is normalized in memory when no current
mapping table is present.

Selected standard names become their current standard mappings. An older
`groups` selection becomes the current internal `Group` mapping. Selected
custom claims become enabled mappings with their internal name retained,
their `claim:` prefix removed from the outgoing Claim when present, and
`urn:oasis:names:tc:SAML:2.0:attrname-format:basic` as Format.

Fields introduced after an older SP was saved are not automatically enabled
merely because a newer release knows about them. Review the current Send
checklist before saving.

## Group Identifier Normalization

The current singular internal and FriendlyName identifier is `Group`.
Supported older SP release lists may use `groups`; TestIdP normalizes that
selection to `Group`. The outgoing Attribute Name remains independently
editable in the SP mapping table.

## Missing Canonicalization Field

An older SP file without `canonicalization_method` loads with Exclusive XML
Canonicalization 1.0:

```text
http://www.w3.org/2001/10/xml-exc-c14n#
```

That is also the default for new SPs. An explicitly present empty or
unsupported value is invalid and disables only that SP.

## Former Metadata URL Used as Entity ID

The sole current IdP Entity ID is:

```text
<public_base_url>/entity
```

`<public_base_url>/saml/metadata` remains an equivalent metadata download
route, but it is not a second issuer. If an older SP registration trusted
`/saml/metadata` as the IdP issuer, change it to the exact `/entity` URL or
refresh it from current metadata.

## Canonical Rewrite Behavior

The next successful admin save writes complete current canonical files. For
users this regenerates section layout comments and current columns while
preserving entry comments. For SPs it writes current ordered mappings,
explicit current fields such as canonicalization, and removes obsolete
release-list fields.

A rewrite does not preserve standalone comments or former formatting. It is
not performed when validation fails. After an external edit, use the
corresponding Reload action; after a manual `config.toml` edit, restart the
process.
