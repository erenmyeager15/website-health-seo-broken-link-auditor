# Guarded production parser compatibility

The lockfile pins Apify 3.7.2, Crawlee 3.18.2, their nested Cheerio 1.0.0-rc.12 parser, and the direct Cheerio 1.2.0 parser. The production dependency overrides select patched versions; Node 24 is required. scripts/verify-sdk-parser-compat.cjs verifies exact package identities, source paths, file SHA-256 digests and upstream DomHandler 6.0.1 predicate semantics. It appends just the official isTag re-export to DomUtils 4.1.2, whose older consumer expects that public predicate. It rejects unreviewed package/hash changes. Do not disable the guard or force an incompatible update.

Build uses locked npm ci --include=dev, then a fresh locked production-only install, compatibility check and production audit. Tests use the actual nested SDK parser and direct actor parser. Remove the bridge only when a reviewed upstream compatibility upgrade passes the same tests and clean production installation.
